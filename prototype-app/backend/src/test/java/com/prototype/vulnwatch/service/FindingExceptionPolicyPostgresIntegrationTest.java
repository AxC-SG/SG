package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionPolicyRow;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.FindingSuppressionDecisionRequest;
import com.prototype.vulnwatch.dto.FindingSuppressionRequestCreate;
import com.prototype.vulnwatch.repo.FindingExceptionPolicyRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** One exception policy for every finding kind (Ownership Release 3 B2), against the real tenant schema. */
@PostgresIntegrationTest
class FindingExceptionPolicyPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_exception_policy");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private RequestActorService actors;

    @Autowired private FindingSuppressionRequestService suppressions;
    @Autowired private CanonicalSuppressionMutationService mutations;
    @Autowired private FindingExceptionPolicyRepository policies;
    @Autowired private FindingRepository findings;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID vulnerability;

    @BeforeEach
    void setUp() {
        String slug = "exc-pol-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        when(actors.currentActor()).thenReturn(new RequestActor("admin-1", false, tenant.getId(), slug, Set.of("TENANT_ADMIN"),
                TenantAccessMode.TENANT_MEMBERSHIP, null, null));
        vulnerability = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Policy fixture', 'HIGH', false, now(), now())""",
                vulnerability, "CVE-2026-" + (10000 + (int) (Math.random() * 89999))));
        enter();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void vulnerabilityFindingExceptionRequestAppliesItsTypeOnApproval() {
        UUID id = vulnerabilityFinding();
        var created = suppressions.create(id, new FindingSuppressionRequestCreate("Vendor fix pending", "WAF rule",
                Instant.now().plus(30, ChronoUnit.DAYS), FindingExceptionType.ACCEPTED_RISK));
        assertThat(created.findingKind()).isEqualTo("VULNERABILITY");
        assertThat(jdbc.queryForObject("SELECT exception_type FROM finding_suppression_requests WHERE id = ?", String.class,
                created.id())).isEqualTo("ACCEPTED_RISK");

        suppressions.decide(created.id(), new FindingSuppressionDecisionRequest("APPROVE", "reviewed"));

        assertThat(jdbc.queryForMap("SELECT status, exception_type FROM findings WHERE id = ?", id))
                .containsEntry("status", "SUPPRESSED").containsEntry("exception_type", "ACCEPTED_RISK");
    }

    @Test
    void acceptedRiskRequestNeedsAFiniteExpiryWithinTheMaximum() {
        UUID id = vulnerabilityFinding();
        assertThatThrownBy(() -> suppressions.create(id, new FindingSuppressionRequestCreate("r", "WAF rule",
                Instant.now().plus(400, ChronoUnit.DAYS), FindingExceptionType.ACCEPTED_RISK)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void policyRowOverridesDefault() {
        UUID id = vulnerabilityFinding();
        Finding finding = findings.findById(id).orElseThrow();
        mutations.suppress(finding, "default is open", null, null, null, SuppressionMutationSource.DIRECT_TENANT_ADMIN, "admin-1");
        findings.save(finding);

        FindingExceptionPolicyRow row = new FindingExceptionPolicyRow();
        row.setTenantId(tenant.getId());
        row.setFindingKind("VULNERABILITY");
        row.setSeverity("HIGH");
        row.setMaxDays(30);
        row.setRequestRequired(true);
        policies.saveAndFlush(row);

        UUID other = vulnerabilityFinding();
        Finding direct = findings.findById(other).orElseThrow();
        assertThatThrownBy(() -> mutations.suppress(direct, "now needs a request", Instant.now().plus(5, ChronoUnit.DAYS),
                null, null, SuppressionMutationSource.DIRECT_TENANT_ADMIN, "admin-1"))
                .isInstanceOfSatisfying(ExceptionPolicyConflictException.class,
                        e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.CONFLICT));

        // An approved request still applies, but now only within the row's 30-day maximum.
        assertThatThrownBy(() -> suppressions.create(other, new FindingSuppressionRequestCreate("r", "WAF rule",
                Instant.now().plus(31, ChronoUnit.DAYS), FindingExceptionType.DEFERRED)))
                .isInstanceOf(IllegalArgumentException.class);
        var request = suppressions.create(other, new FindingSuppressionRequestCreate("r", "WAF rule",
                Instant.now().plus(20, ChronoUnit.DAYS), FindingExceptionType.FALSE_POSITIVE));
        suppressions.decide(request.id(), new FindingSuppressionDecisionRequest("APPROVE", "ok"));
        assertThat(jdbc.queryForObject("SELECT exception_type FROM findings WHERE id = ?", String.class, other))
                .isEqualTo("FALSE_POSITIVE");
    }

    @Test
    void directSuppressionHonoursTheRowMaximumWithOrWithoutAType() {
        savePolicy(false, 30);
        UUID id = vulnerabilityFinding();
        Instant sixtyDays = Instant.now().plus(60, ChronoUnit.DAYS);
        assertThatThrownBy(() -> suppressions.suppressDirectly(id,
                new FindingSuppressionRequestCreate("r", "WAF rule", sixtyDays)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> suppressions.suppressDirectly(id,
                new FindingSuppressionRequestCreate("r", "WAF rule", sixtyDays, FindingExceptionType.ACCEPTED_RISK)))
                .isInstanceOf(IllegalArgumentException.class);
        suppressions.suppressDirectly(id, new FindingSuppressionRequestCreate("r", "WAF rule",
                Instant.now().plus(10, ChronoUnit.DAYS), FindingExceptionType.ACCEPTED_RISK));
        assertThat(jdbc.queryForObject("SELECT exception_type FROM findings WHERE id = ?", String.class, id))
                .isEqualTo("ACCEPTED_RISK");
    }

    @Test
    void falsePositiveRequestWithoutExpiryIsCreatedAndApproved() {
        UUID id = vulnerabilityFinding();
        var created = suppressions.create(id, new FindingSuppressionRequestCreate("Not exploitable", "n/a", null,
                FindingExceptionType.FALSE_POSITIVE));
        assertThat(created.proposedSuppressedUntil()).isNull();
        assertThat(suppressions.list()).extracting(r -> r.id()).contains(created.id());
        suppressions.decide(created.id(), new FindingSuppressionDecisionRequest("APPROVE", "ok"));
        assertThat(jdbc.queryForMap("SELECT exception_type, suppressed_until FROM findings WHERE id = ?", id))
                .containsEntry("exception_type", "FALSE_POSITIVE").containsEntry("suppressed_until", null);
        assertThatThrownBy(() -> suppressions.create(vulnerabilityFinding(), new FindingSuppressionRequestCreate(
                "r", "c", null, FindingExceptionType.DEFERRED))).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void systemCopyIgnoresNonCryptoRowGates() {
        UUID source = vulnerabilityFinding();
        Finding from = findings.findById(source).orElseThrow();
        mutations.suppress(from, FindingExceptionType.FALSE_POSITIVE, "dup", null, null, null,
                SuppressionMutationSource.DIRECT_TENANT_ADMIN, "admin-1");
        findings.save(from);
        savePolicy(true, 30);
        UUID target = vulnerabilityFinding();
        Finding copy = findings.findById(target).orElseThrow();
        mutations.copySuppression(findings.findById(source).orElseThrow(), copy, "system");
        findings.save(copy);
        assertThat(jdbc.queryForObject("SELECT exception_type FROM findings WHERE id = ?", String.class, target))
                .isEqualTo("FALSE_POSITIVE");
    }

    private void savePolicy(boolean requestRequired, int maxDays) {
        FindingExceptionPolicyRow row = new FindingExceptionPolicyRow();
        row.setTenantId(tenant.getId());
        row.setFindingKind("VULNERABILITY");
        row.setSeverity("HIGH");
        row.setMaxDays(maxDays);
        row.setRequestRequired(requestRequired);
        policies.saveAndFlush(row);
    }

    @Test
    void policyTableIsTenantIsolatedAndValueChecked() {
        assertThat(jdbc.queryForObject("""
                SELECT relrowsecurity AND relforcerowsecurity FROM pg_class
                 WHERE oid = 'finding_exception_policy'::regclass""", Boolean.class)).isTrue();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM pg_policies WHERE tablename = 'finding_exception_policy'
                   AND policyname = 'tenant_isolation' AND schemaname = current_schema()""", Integer.class)).isEqualTo(1);
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO finding_exception_policy (tenant_id, finding_kind, severity, max_days)
                VALUES (?, 'VULNERABILITY', 'SEVERE', 30)""", tenant.getId())).isInstanceOf(DataIntegrityViolationException.class);
        for (int days : new int[] {0, 366}) {
            assertThatThrownBy(() -> jdbc.update("""
                    INSERT INTO finding_exception_policy (tenant_id, finding_kind, severity, max_days)
                    VALUES (?, 'VULNERABILITY', 'LOW', ?)""", tenant.getId(), days)).isInstanceOf(DataIntegrityViolationException.class);
        }
        suppressions.create(vulnerabilityFinding(), new FindingSuppressionRequestCreate("r", "WAF rule",
                Instant.now().plus(5, ChronoUnit.DAYS)));
        assertThat(jdbc.queryForObject("SELECT exception_type FROM finding_suppression_requests", String.class))
                .isEqualTo("DEFERRED");
        assertThatThrownBy(() -> jdbc.update("UPDATE finding_suppression_requests SET exception_type = 'WONTFIX'"))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    private UUID vulnerabilityFinding() {
        UUID asset = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                asset, "host-" + asset, "host-" + asset);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, vulnerability_id, asset_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 7.0, 0.9, 'OPEN', 'VULNERABILITY', ?, ?)""",
                id, tenant.getId(), "F-" + id.toString().substring(0, 8), vulnerability, asset);
        return id;
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
