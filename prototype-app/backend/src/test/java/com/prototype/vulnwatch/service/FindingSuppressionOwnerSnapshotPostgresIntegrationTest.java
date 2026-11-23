package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Tenant;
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
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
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
 * Suppression requests record the finding's live owner when requested and when decided (tenant V23
 * {@code owner_team_id_at_request} / {@code owner_team_id_at_decision}), the same way campaign exceptions do. The
 * actor and the CRYPTO policy guard are stubbed; the database, entity mapping and the owner read are real.
 */
@PostgresIntegrationTest
class FindingSuppressionOwnerSnapshotPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_suppression_owner_snapshot");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private RequestActorService actors;
    @MockitoBean private FindingExceptionPolicyService guard;

    @Autowired private FindingSuppressionRequestService suppressions;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID identity;

    @BeforeEach
    void setUp() {
        String slug = "sup-own-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        when(actors.currentActor()).thenReturn(new RequestActor("admin-1", false, tenant.getId(), slug, Set.of("TENANT_ADMIN"),
                TenantAccessMode.TENANT_MEMBERSHIP, null, null));
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        identity = teams.createTeam("Identity", null, null, "admin").id();
        when(guard.isCrypto(any())).thenReturn(true);
        when(guard.canonicalSeverity(any())).thenReturn("HIGH");
        when(guard.policyFor(any())).thenReturn(new FindingExceptionPolicyService.ExceptionPolicy(30, false, false));
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void requestAndDecisionEachRecordTheLiveOwner() {
        authority("CORE", "CANONICAL");
        authority("CLOUD_BOM", "CANONICAL");
        enter();
        UUID host = ownedHost(payments, "web-1");
        UUID subject = inventory.subjectForAsset(host).orElseThrow();
        UUID finding = cryptoFinding(host, subject);

        UUID request = suppressions.create(finding, input()).id();
        assertThat(snapshot(request)).containsEntry("owner_team_id_at_request", payments)
                .containsEntry("owner_team_id_at_decision", null);
        UUID assignmentAtRequest = (UUID) snapshot(request).get("ownership_assignment_id_at_request");
        assertThat(assignmentAtRequest).isNotNull();

        // The owner changes before the decision: Identity now holds a winning manual claim.
        claims.recordClaim(new ClaimRequest(subject, identity, null, "MANUAL", "MANUAL", null, "manual:" + subject, "v1",
                "manual", Instant.now(), null, null, "Moved to Identity", "admin"));
        suppressions.decide(request, new FindingSuppressionDecisionRequest("REJECT", "not justified"));

        Map<String, Object> decided = snapshot(request);
        assertThat(decided).containsEntry("status", "REJECTED")
                .containsEntry("owner_team_id_at_request", payments)
                .containsEntry("owner_team_id_at_decision", identity);
        assertThat(decided.get("ownership_assignment_id_at_decision")).isNotNull();
    }

    @Test
    void aFindingWhoseDomainIsNotCanonicalRecordsNoTeam() {
        authority("CORE", "CANONICAL");
        authority("CLOUD_BOM", "DARK");
        enter();
        UUID host = ownedHost(payments, "web-2");
        UUID finding = cryptoFinding(host, inventory.subjectForAsset(host).orElseThrow());

        UUID request = suppressions.create(finding, input()).id();
        suppressions.decide(request, new FindingSuppressionDecisionRequest("REJECT", "not justified"));

        Map<String, Object> row = snapshot(request);
        assertThat(row).containsEntry("owner_team_id_at_request", null).containsEntry("ownership_assignment_id_at_request", null)
                .containsEntry("owner_team_id_at_decision", null).containsEntry("ownership_assignment_id_at_decision", null);
    }

    private static FindingSuppressionRequestCreate input() {
        return new FindingSuppressionRequestCreate("Vendor fix pending", "Isolated network", Instant.now().plus(30, ChronoUnit.DAYS));
    }

    private Map<String, Object> snapshot(UUID request) {
        return jdbc.queryForMap("SELECT status, owner_team_id_at_request, ownership_assignment_id_at_request, owner_team_id_at_decision,"
                + " ownership_assignment_id_at_decision FROM finding_suppression_requests WHERE id = ?", request);
    }

    private UUID ownedHost(UUID team, String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, name + "-" + id, name);
        claims.recordClaim(new ClaimRequest(inventory.subjectForAsset(id).orElseThrow(), team, null, "SERVICENOW", "SERVICENOW", null,
                "servicenow:cmdb_ci:" + id + ":support_group", "v1", "servicenow-cmdb-1", Instant.now(), null, null, null, "test"));
        return id;
    }

    /** A CRYPTO finding already linked to a subject, as the CLOUD_BOM switch leaves it. */
    private UUID cryptoFinding(UUID asset, UUID subject) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CBOM_RULE', 5.0, 1.0, 'OPEN', 'CRYPTO', ?, ?)""",
                id, tenant.getId(), "C-" + id.toString().substring(0, 8), asset, subject);
        return id;
    }

    private void authority(String domain, String state) {
        boolean canonical = "CANONICAL".equals(state);
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, ?, CASE WHEN ? THEN now() END, 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state, accepted_by = EXCLUDED.accepted_by,
                       accepted_at = EXCLUDED.accepted_at""", tenant.getId(), domain, state, canonical ? "test" : null, canonical));
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
