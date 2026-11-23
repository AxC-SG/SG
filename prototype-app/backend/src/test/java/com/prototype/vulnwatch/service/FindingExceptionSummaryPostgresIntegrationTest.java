package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.dto.FindingExceptionSummaryResponse;
import com.prototype.vulnwatch.dto.FindingSuppressionDecisionRequest;
import com.prototype.vulnwatch.dto.FindingSuppressionRequestCreate;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import jakarta.persistence.EntityNotFoundException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * The exception panel's read model (Ownership Release 3, B7) keeps the owner at request and the owner at decision as two
 * separate immutable snapshots, so an owner change between the two is visible and a later change rewrites neither.
 */
@PostgresIntegrationTest
class FindingExceptionSummaryPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_exception_summary");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private RequestActorService actors;

    @Autowired private FindingSuppressionRequestService suppressions;
    @Autowired private FindingExceptionSummaryService summaries;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID identity;

    @BeforeEach
    void setUp() {
        String slug = "exc-sum-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        when(actors.currentActor()).thenReturn(new RequestActor("admin-1", false, tenant.getId(), slug, Set.of("TENANT_ADMIN"),
                TenantAccessMode.TENANT_MEMBERSHIP, null, null));
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        identity = teams.createTeam("Identity", null, null, "admin").id();
        authority("CORE", "CANONICAL");
        enter();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void panelShowsOwnerAtRequestAndDecisionSeparately() {
        UUID host = ownedHost(payments);
        UUID subject = inventory.subjectForAsset(host).orElseThrow();
        UUID finding = vulnerabilityFinding(host, subject);

        UUID request = suppressions.create(finding, new FindingSuppressionRequestCreate("Scanner misread", "Isolated network",
                Instant.now().plus(30, ChronoUnit.DAYS), com.prototype.vulnwatch.domain.FindingExceptionType.ACCEPTED_RISK)).id();

        FindingExceptionSummaryResponse pending = summaries.summary(finding);
        assertThat(pending.exceptionState()).isEqualTo("REQUESTED");
        assertThat(pending.exceptionType()).isEqualTo("ACCEPTED_RISK");
        assertThat(pending.compensatingControl()).isEqualTo("Isolated network");
        assertThat(pending.ownerTeamAtRequest().name()).isEqualTo("Payments");
        assertThat(pending.currentOwnerTeam().name()).isEqualTo("Payments");
        assertThat(pending.currentOwnershipStatus()).isEqualTo("OWNED");
        assertThat(pending.requestedBy()).isEqualTo("admin-1");
        assertThat(pending.ownerTeamAtDecision()).isNull();
        assertThat(pending.decidedBy()).isNull();

        // The owner changes between the request and the decision: Identity now holds a winning manual claim.
        claims.recordClaim(new ClaimRequest(subject, identity, null, "MANUAL", "MANUAL", null, "manual:" + subject, "v1",
                "manual", Instant.now(), null, null, "Moved to Identity", "admin"));
        suppressions.decide(request, new FindingSuppressionDecisionRequest("APPROVE", "ok"));

        FindingExceptionSummaryResponse decided = summaries.summary(finding);
        assertThat(decided.exceptionState()).isEqualTo("ACTIVE");
        assertThat(decided.exceptionType()).isEqualTo("ACCEPTED_RISK");
        assertThat(decided.compensatingControl()).isEqualTo("Isolated network");
        assertThat(decided.requestStatus()).isEqualTo("APPROVED");
        assertThat(decided.ownerTeamAtRequest().name()).isEqualTo("Payments");
        assertThat(decided.ownerTeamAtDecision().name()).isEqualTo("Identity");
        assertThat(decided.currentOwnerTeam().name()).isEqualTo("Identity");
        // A later owner change moves only the current owner; both snapshots keep what they recorded.
        claims.recordClaim(new ClaimRequest(subject, payments, null, "MANUAL", "MANUAL", null, "manual-2:" + subject, "v1",
                "manual", Instant.now().plusSeconds(5), null, null, "Moved back", "admin"));
        FindingExceptionSummaryResponse later = summaries.summary(finding);
        assertThat(later.ownerTeamAtRequest().name()).isEqualTo("Payments");
        assertThat(later.ownerTeamAtDecision().name()).isEqualTo("Identity");
        assertThat(decided.decidedBy()).isEqualTo("admin-1");
        assertThat(decided.decidedAt()).isNotNull();
    }

    @Test
    void directSuppressionHasADecisionOwnerButNoRequest() {
        UUID host = ownedHost(payments);
        UUID subject = inventory.subjectForAsset(host).orElseThrow();
        UUID finding = vulnerabilityFinding(host, subject);

        suppressions.suppressDirectly(finding, new FindingSuppressionRequestCreate("Scanner misread", "n/a", null,
                com.prototype.vulnwatch.domain.FindingExceptionType.FALSE_POSITIVE));

        FindingExceptionSummaryResponse summary = summaries.summary(finding);
        assertThat(summary.exceptionState()).isEqualTo("ACTIVE");
        assertThat(summary.exceptionType()).isEqualTo("FALSE_POSITIVE");
        assertThat(summary.requestStatus()).isNull();
        assertThat(summary.ownerTeamAtRequest()).isNull();
        assertThat(summary.ownerTeamAtDecision().name()).isEqualTo("Payments");
        assertThat(summary.compensatingControl()).as("only an accepted risk stores a control").isNull();
    }

    @Test
    void anOpenFindingWithNoRequestHasNoException() {
        UUID host = ownedHost(payments);
        UUID finding = vulnerabilityFinding(host, inventory.subjectForAsset(host).orElseThrow());

        FindingExceptionSummaryResponse summary = summaries.summary(finding);

        assertThat(summary.exceptionState()).isEqualTo("NONE");
        assertThat(summary.exceptionType()).isNull();
        assertThat(summary.ownerTeamAtDecision()).isNull();
    }

    @Test
    void falsePositiveAndDeferredRequestsNeedNoCompensatingControlButAcceptedRiskDoes() {
        UUID host = ownedHost(payments);
        UUID subject = inventory.subjectForAsset(host).orElseThrow();
        Instant until = Instant.now().plus(30, ChronoUnit.DAYS);

        UUID fp = vulnerabilityFinding(host, subject);
        suppressions.create(fp, new FindingSuppressionRequestCreate("Scanner misread", null, null,
                com.prototype.vulnwatch.domain.FindingExceptionType.FALSE_POSITIVE));
        assertThat(summaries.summary(fp).exceptionState()).isEqualTo("REQUESTED");

        UUID deferred = vulnerabilityFinding(host, subject);
        suppressions.create(deferred, new FindingSuppressionRequestCreate("Patch window", "  ", until,
                com.prototype.vulnwatch.domain.FindingExceptionType.DEFERRED));
        assertThat(jdbc.queryForObject("SELECT compensating_control FROM finding_suppression_requests WHERE finding_id = ?",
                String.class, deferred)).isNull();

        UUID risk = vulnerabilityFinding(host, subject);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> suppressions.create(risk,
                new FindingSuppressionRequestCreate("Air-gapped", " ", until,
                        com.prototype.vulnwatch.domain.FindingExceptionType.ACCEPTED_RISK)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("compensating control");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM finding_suppression_requests WHERE finding_id = ?", Integer.class, risk))
                .isZero();
    }

    @Test
    void anUnknownFindingIsNotFound() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> summaries.summary(UUID.randomUUID()))
                .isInstanceOf(EntityNotFoundException.class);
    }

    private UUID ownedHost(UUID team) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, "host-" + id, "host-" + id.toString().substring(0, 6));
        claims.recordClaim(new ClaimRequest(inventory.subjectForAsset(id).orElseThrow(), team, null, "SERVICENOW", "SERVICENOW", null,
                "servicenow:cmdb_ci:" + id + ":support_group", "v1", "servicenow-cmdb-1", Instant.now(), null, null, null, "test"));
        return id;
    }

    /** An OPEN VULNERABILITY finding already linked to the host's subject. */
    private UUID vulnerabilityFinding(UUID asset, UUID subject) {
        UUID id = UUID.randomUUID();
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 8));
        vulnerability.setSource(VulnerabilitySource.NVD);
        vulnerability.setTitle("Exception summary test CVE");
        vulnerability.setSeverity("HIGH");
        vulnerability.setCvssScore(8.0);
        vulnerability.setLastModifiedAt(Instant.now());
        UUID vulnerabilityId = vulnerabilities.save(vulnerability).getId();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?)""",
                id, tenant.getId(), "S-" + id.toString().substring(0, 8), asset, subject, vulnerabilityId);
        return id;
    }

    private void authority(String domain, String state) {
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state, accepted_by = EXCLUDED.accepted_by,
                       accepted_at = EXCLUDED.accepted_at""", tenant.getId(), domain, state));
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
