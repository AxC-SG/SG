package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.CbomTenantSettings;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionPolicyRow;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.CbomTenantSettingsRepository;
import com.prototype.vulnwatch.repo.FindingExceptionPolicyRepository;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.http.HttpStatus;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class FindingExceptionPolicyServiceTest {
    private static final Instant NOW = Instant.parse("2026-11-02T00:00:00Z");
    private static final UUID TENANT_ID = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final Instant TOMORROW = NOW.plusSeconds(86400);
    @Mock CbomTenantSettingsRepository settings;
    @Mock RequestActorService actors;
    @Mock FindingExceptionPolicyRepository rows;
    private FindingExceptionPolicyService policy;
    private Finding finding;

    @BeforeEach
    void setUp() {
        policy = new FindingExceptionPolicyService(rows, settings, actors, Clock.fixed(NOW, ZoneOffset.UTC));
        Tenant tenant = new Tenant();
        tenant.setId(TENANT_ID);
        finding = new Finding();
        finding.setTenant(tenant);
        finding.setFindingKind("VULNERABILITY");
        finding.setSeverityOverride("HIGH");
        lenient().when(settings.findById(TENANT_ID)).thenReturn(Optional.empty());
        lenient().when(rows.findByTenantIdAndFindingKindAndSeverity(any(), any(), any())).thenReturn(Optional.empty());
    }

    private String cryptoCode(Runnable call) {
        return assertThrows(CryptoSuppressionPolicyException.class, call::run).getReasonCode();
    }

    @Test
    void cryptoRulesUnchanged() {
        finding.setFindingKind("CRYPTO");
        FindingExceptionType d = FindingExceptionType.DEFERRED;
        // null and past expiry
        assertEquals("FINITE_EXPIRY_REQUIRED", cryptoCode(
                () -> policy.check(finding, d, null, SuppressionMutationSource.APPROVED_REQUEST)));
        assertEquals("FINITE_EXPIRY_REQUIRED", cryptoCode(
                () -> policy.check(finding, d, NOW, SuppressionMutationSource.APPROVED_REQUEST)));
        // maximum per severity (HIGH default 90 days)
        assertEquals("EXPIRY_EXCEEDS_MAXIMUM", cryptoCode(
                () -> policy.check(finding, d, NOW.plusSeconds(91L * 86400), SuppressionMutationSource.APPROVED_REQUEST)));
        assertDoesNotThrow(() -> policy.check(finding, d, NOW.plusSeconds(90L * 86400),
                SuppressionMutationSource.APPROVED_REQUEST));
        // critical and unknown require an approved request
        for (String severity : new String[] {"CRITICAL", "UNKNOWN"}) {
            finding.setSeverityOverride(severity);
            assertEquals("CRITICAL_REQUIRES_APPROVAL", cryptoCode(
                    () -> policy.check(finding, d, TOMORROW, SuppressionMutationSource.DIRECT_TENANT_ADMIN)));
            assertEquals("CRITICAL_REQUIRES_APPROVAL", cryptoCode(
                    () -> policy.check(finding, d, TOMORROW, SuppressionMutationSource.AUTOMATED_RULE)));
            assertDoesNotThrow(() -> policy.check(finding, d, TOMORROW, SuppressionMutationSource.APPROVED_REQUEST));
        }
        // the tenant different-approver setting
        finding.setSeverityOverride("HIGH");
        CbomTenantSettings tenantSettings = new CbomTenantSettings();
        tenantSettings.setRequireDistinctSuppressionApprover(true);
        when(settings.findById(TENANT_ID)).thenReturn(Optional.of(tenantSettings));
        assertEquals("DISTINCT_APPROVER_REQUIRED", cryptoCode(
                () -> policy.check(finding, d, TOMORROW, SuppressionMutationSource.AUTOMATED_RULE)));
        assertDoesNotThrow(() -> policy.check(finding, d, TOMORROW, SuppressionMutationSource.APPROVED_REQUEST));
        when(settings.findById(TENANT_ID)).thenReturn(Optional.empty());
        // the direct administrator must be a directly assigned tenant admin; support sessions cannot
        when(actors.currentActor()).thenReturn(new RequestActor("support", false, TENANT_ID, "tenant",
                Set.of("TENANT_ADMIN"), TenantAccessMode.SUPPORT_WRITE_ENABLED, UUID.randomUUID(), NOW.plusSeconds(3600)));
        assertEquals("DIRECT_TENANT_ADMIN_REQUIRED", cryptoCode(
                () -> policy.check(finding, d, TOMORROW, SuppressionMutationSource.DIRECT_TENANT_ADMIN)));
        when(actors.currentActor()).thenReturn(new RequestActor("admin", false, TENANT_ID, "tenant",
                Set.of("TENANT_ADMIN"), TenantAccessMode.TENANT_MEMBERSHIP, null, null));
        assertDoesNotThrow(() -> policy.check(finding, d, TOMORROW, SuppressionMutationSource.DIRECT_TENANT_ADMIN));
        // the legacy cutover is exempt
        assertDoesNotThrow(() -> policy.check(finding, d, null, SuppressionMutationSource.LEGACY_V11_CUTOVER));
        // tenant-configured maximum is honoured
        CbomTenantSettings custom = new CbomTenantSettings();
        custom.setHighSuppressionMaxDays(10);
        when(settings.findById(TENANT_ID)).thenReturn(Optional.of(custom));
        assertEquals(10, policy.policyFor(finding).maxDays());
        assertEquals("EXPIRY_EXCEEDS_MAXIMUM", cryptoCode(
                () -> policy.check(finding, d, NOW.plusSeconds(11L * 86400), SuppressionMutationSource.APPROVED_REQUEST)));
    }

    @Test
    void nonCryptoDefaultsAreOpen() {
        assertEquals(new FindingExceptionPolicyService.ExceptionPolicy(365, false, false), policy.policyFor(finding));
        assertDoesNotThrow(() -> policy.check(finding, FindingExceptionType.DEFERRED, TOMORROW,
                SuppressionMutationSource.DIRECT_TENANT_ADMIN));
        assertDoesNotThrow(() -> policy.enforce(finding, FindingExceptionType.DEFERRED, null,
                SuppressionMutationSource.AUTOMATED_RULE));
    }

    @Test
    void acceptedRiskWithoutExpiryRejected() {
        assertThrows(IllegalArgumentException.class, () -> policy.check(finding, FindingExceptionType.ACCEPTED_RISK, null,
                SuppressionMutationSource.APPROVED_REQUEST, "WAF rule"));
        assertThrows(IllegalArgumentException.class, () -> policy.check(finding, FindingExceptionType.ACCEPTED_RISK,
                NOW.plusSeconds(366L * 86400), SuppressionMutationSource.APPROVED_REQUEST, "WAF rule"));
    }

    @Test
    void acceptedRiskWithoutCompensatingControlRejected() {
        assertThrows(IllegalArgumentException.class, () -> policy.check(finding, FindingExceptionType.ACCEPTED_RISK,
                TOMORROW, SuppressionMutationSource.APPROVED_REQUEST, "  "));
        assertThrows(IllegalArgumentException.class, () -> policy.check(finding, FindingExceptionType.ACCEPTED_RISK,
                TOMORROW, SuppressionMutationSource.APPROVED_REQUEST, null));
        assertDoesNotThrow(() -> policy.check(finding, FindingExceptionType.ACCEPTED_RISK, TOMORROW,
                SuppressionMutationSource.APPROVED_REQUEST, "WAF rule"));
    }

    @Test
    void falsePositiveWithoutExpiryAllowed() {
        assertDoesNotThrow(() -> policy.check(finding, FindingExceptionType.FALSE_POSITIVE, null,
                SuppressionMutationSource.APPROVED_REQUEST, null));
        assertThrows(IllegalArgumentException.class, () -> policy.check(finding, FindingExceptionType.DEFERRED, null,
                SuppressionMutationSource.APPROVED_REQUEST));
    }

    @Test
    void policyRowOverridesDefault() {
        finding.setSeverityOverride("CRITICAL");
        FindingExceptionPolicyRow row = new FindingExceptionPolicyRow();
        row.setMaxDays(7);
        row.setRequestRequired(true);
        when(rows.findByTenantIdAndFindingKindAndSeverity(TENANT_ID, "VULNERABILITY", "CRITICAL"))
                .thenReturn(Optional.of(row));

        assertEquals(new FindingExceptionPolicyService.ExceptionPolicy(7, true, false), policy.policyFor(finding));
        ExceptionPolicyConflictException direct = assertThrows(ExceptionPolicyConflictException.class, () -> policy.enforce(finding,
                FindingExceptionType.DEFERRED, TOMORROW, SuppressionMutationSource.DIRECT_TENANT_ADMIN));
        assertEquals(HttpStatus.CONFLICT, direct.getStatusCode());
        assertDoesNotThrow(() -> policy.enforce(finding, FindingExceptionType.DEFERRED, TOMORROW,
                SuppressionMutationSource.APPROVED_REQUEST));
        assertThrows(IllegalArgumentException.class, () -> policy.check(finding, FindingExceptionType.DEFERRED,
                NOW.plusSeconds(8L * 86400), SuppressionMutationSource.APPROVED_REQUEST));
    }

    @Test
    void fourArgCheckRejectsAcceptedRiskBecauseItHasNoControl() {
        assertThrows(IllegalArgumentException.class, () -> policy.check(finding, FindingExceptionType.ACCEPTED_RISK,
                TOMORROW, SuppressionMutationSource.APPROVED_REQUEST));
    }

    @Test
    void systemCopyIsExemptFromNonCryptoRowGatesButCryptoStaysGated() {
        FindingExceptionPolicyRow row = new FindingExceptionPolicyRow();
        row.setMaxDays(30);
        row.setRequestRequired(true);
        row.setDistinctApprover(true);
        when(rows.findByTenantIdAndFindingKindAndSeverity(TENANT_ID, "VULNERABILITY", "HIGH")).thenReturn(Optional.of(row));
        assertDoesNotThrow(() -> policy.enforce(finding, FindingExceptionType.DEFERRED, null,
                SuppressionMutationSource.SYSTEM_COPY));
        assertThrows(ExceptionPolicyConflictException.class, () -> policy.enforce(finding, FindingExceptionType.DEFERRED,
                TOMORROW, SuppressionMutationSource.AUTOMATED_RULE));

        finding.setFindingKind("CRYPTO");
        finding.setSeverityOverride("CRITICAL");
        assertEquals("CRITICAL_REQUIRES_APPROVAL", cryptoCode(() -> policy.enforce(finding, FindingExceptionType.DEFERRED,
                TOMORROW, SuppressionMutationSource.SYSTEM_COPY)));
    }

    @Test
    void cryptoFalsePositiveWithoutExpiryPasses() {
        finding.setFindingKind("CRYPTO");
        assertDoesNotThrow(() -> policy.check(finding, FindingExceptionType.FALSE_POSITIVE, null,
                SuppressionMutationSource.APPROVED_REQUEST));
    }
}
