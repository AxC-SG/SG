package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.FindingResponse;
import com.prototype.vulnwatch.dto.FindingsFilter;
import com.prototype.vulnwatch.dto.FindingsFilterRequest;
import com.prototype.vulnwatch.service.FindingQueryService;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * Real-PostgreSQL proof for finding ownership reads (plan §9.7, §9.8): finding responses report the live canonical
 * team through the ownership envelope without persisting it, and the owner filters use it.
 */
@PostgresIntegrationTest
class FindingOwnershipCompatibilityPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_ownership_compat");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private FindingQueryService findings;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private FindingSubjectAdapterRegistry findingSubjects;
    @Autowired private OwnershipClaimService claims;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;

    @BeforeEach
    void setUp() {
        String slug = "own-compat-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void responsesShowLiveCanonicalOwnershipAndNeverTheLegacyLabel() {
        UUID asset = asset();
        UUID vulnerabilityFinding = finding(asset, "VULNERABILITY");
        UUID aiFinding = finding(asset, "AI_POSTURE");

        // Before any subject or claim: Unowned, never the asset's free-text owner_team.
        Map<UUID, FindingResponse> before = latest();
        assertThat(before.get(vulnerabilityFinding).ownership())
                .containsEntry("displayName", "Unowned")
                .doesNotContainKey("authorityState");

        UUID subject = inventory.subjectForAsset(asset).orElseThrow();
        findingSubjects.subjectForFinding(vulnerabilityFinding);
        assertThat(findingSubjects.subjectForFinding(aiFinding)).as("an AI finding with no AI target links to nothing").isEmpty();
        claims.recordClaim(new ClaimRequest(subject, payments, null, "SERVICENOW", "SERVICENOW", null, "cmdb_ci:web-1",
                "v1", "sn", Instant.now(), null, null, null, "sn"));

        Map<UUID, FindingResponse> after = latest();
        FindingResponse canonical = after.get(vulnerabilityFinding);
        assertThat(canonical.ownership())
                .containsEntry("displayName", "Payments")
                .containsEntry("ownerTeamId", payments.toString())
                .containsEntry("ownershipStatus", "OWNED")
                .containsEntry("sourceSystem", "SERVICENOW")
                .containsEntry("supportGroup", "SN-NET-OPS");

        FindingResponse ai = after.get(aiFinding);
        assertThat(ai.ownership()).containsEntry("displayName", "Unowned").containsEntry("ownershipStatus", "UNOWNED");

        // The adapter persists nothing: a rename shows up immediately.
        teams.renameTeam(payments, "Payments Platform", teams.team(payments).orElseThrow().version(), "admin");
        FindingResponse detail = findings.toResponse(findings.listEntitiesByTenantAndIds(tenant, List.of(vulnerabilityFinding)).get(0));
        assertThat(detail.ownership()).containsEntry("displayName", "Payments Platform");
    }

    @Test
    void ownerTeamAndStatusFiltersUseCanonicalOwnershipOnCursorPagingOnly() {
        UUID asset = asset();
        UUID owned = finding(asset, "VULNERABILITY");
        UUID ai = finding(asset, "AI_POSTURE");
        UUID orphanAsset = asset();
        UUID unowned = finding(orphanAsset, "VULNERABILITY");

        UUID subject = inventory.subjectForAsset(asset).orElseThrow();
        findingSubjects.subjectForFinding(owned);
        inventory.subjectForAsset(orphanAsset);
        findingSubjects.subjectForFinding(unowned);
        claims.recordClaim(new ClaimRequest(subject, payments, null, "SERVICENOW", "SERVICENOW", null, "cmdb_ci:web-1",
                "v1", "sn", Instant.now(), null, null, null, "sn"));

        assertThat(cursor(ownerFilter(payments, null))).as("the owner filter covers VULNERABILITY findings")
                .containsExactly(owned);
        assertThat(cursor(ownerFilter(null, "unowned"))).containsExactly(unowned);
        assertThat(cursor(ownerFilter(payments, "CONFLICT"))).isEmpty();
        assertThat(cursor(ownerFilter(null, null))).contains(owned, ai, unowned);
        assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> cursor(ownerFilter(null, "BOGUS"))))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
        // Offset (JPA) paging refuses instead of silently ignoring the filter.
        assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> findings.listByTenantPage(tenant, 0, 25, ownerFilter(payments, null))))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
    }

    private java.util.List<UUID> cursor(FindingsFilter filter) {
        return findings.listByTenantCursor(tenant, null, 50, filter).items().stream().map(FindingResponse::id).toList();
    }

    private static FindingsFilter ownerFilter(UUID teamId, String status) {
        FindingsFilterRequest request = new FindingsFilterRequest();
        request.setOwnerTeamId(teamId);
        request.setOwnershipStatus(status);
        return request.toFilter();
    }

    private Map<UUID, FindingResponse> latest() {
        return findings.listLatestByTenant(tenant, 50).stream().collect(Collectors.toMap(FindingResponse::id, r -> r));
    }

    private UUID asset() {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type, owner_team, support_group)
                VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST', 'Legacy Ops', 'SN-NET-OPS')""", id, "web-" + id, "web-" + id);
        return id;
    }

    private UUID finding(UUID asset, String kind) {
        UUID id = UUID.randomUUID();
        UUID vulnerability = "VULNERABILITY".equals(kind) ? vulnerability() : null;
        jdbc.update("""
                INSERT INTO findings (id, created_at, creation_source, display_id, matched_by, risk_score, confidence_score, status, updated_at,
                                      finding_kind, asset_id, vulnerability_id, tenant_id)
                VALUES (?, now(), 'MANUAL', ?, 'test', 1.0, 0.9, 'OPEN', now(), ?, ?, ?, ?)""",
                id, "F-" + id.toString().substring(0, 6), kind, asset, vulnerability, tenant.getId());
        return id;
    }

    private UUID vulnerability() {
        UUID id = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'test vulnerability', 'HIGH', false, now(), now())""", id, "CVE-2026-" + id.toString().substring(0, 5)));
        enter();
        return id;
    }


    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
