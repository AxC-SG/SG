package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.dto.FindingCountBucketResponse;
import com.prototype.vulnwatch.dto.FindingsFilter;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipResolutionService;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * The findings list's owner team, status and owner grouping read the effective cache, and a small ownership change is
 * in the cache as soon as it commits, with no maintenance pass. They never read the free-text asset owner columns.
 * Offset (JPA) paging refuses the owner group, as it refuses the other ownership filters.
 */
@PostgresIntegrationTest
class FindingProjectionOwnershipAfterCommitPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("finding_projection_owner_after_commit");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private FindingProjectionQueryService projection;
    @Autowired private FindingQueryService findings;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private OwnershipResolutionService resolution;
    @Autowired private TeamNamespaceService teams;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        String slug = "fpl-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Projection live owner test CVE");
        v.setDescriptionSnippet("test");
        v.setSeverity("HIGH");
        v.setCvssScore(8.5);
        v.setPublishedAt(Instant.now());
        v.setLastModifiedAt(Instant.now());
        vulnerability = vulnerabilities.save(v);
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void ownerColumnsAndGroupingShowAChangeAsSoonAsItCommits() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID owned = finding(ownedHost(payments, "Legacy Owners"));
        UUID unowned = finding(host("Legacy Owners"));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_effective_cache WHERE invalidated_at IS NULL", Long.class))
                .as("both subjects were cached right after their commits, with no maintenance pass").isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_cache_invalidation", Long.class))
                .as("nothing is left for the job").isZero();

        var rows = projection.loadRows(tenant, filter(null, null));
        assertThat(rows).filteredOn(r -> r.findingId().equals(owned)).singleElement().satisfies(r -> {
            assertThat(r.ownerTeamId()).isEqualTo(payments);
            assertThat(r.ownershipStatus()).isEqualTo("OWNED");
        });
        assertThat(rows).filteredOn(r -> r.findingId().equals(unowned)).singleElement().satisfies(r -> {
            assertThat(r.ownerTeamId()).isNull();
            assertThat(r.ownershipStatus()).isEqualTo("UNOWNED");
        });

        assertThat(projection.groupCounts(tenant, filter(null, null), "owner"))
                .as("groups are canonical teams, never the free-text asset owner")
                .extracting(FindingCountBucketResponse::key).containsExactlyInAnyOrder("Payments", "Unassigned");
        assertThat(projection.queryPage(tenant, filter("owner", "Payments"), null, 50).findingIds()).containsExactly(owned);
        assertThat(projection.queryPage(tenant, filter("owner", "Legacy Owners"), null, 50).findingIds()).isEmpty();
    }

    @Test
    void offsetPagingRefusesTheOwnerGroup() {
        assertThatThrownBy(() -> findings.listByTenantPage(tenant, 0, 50, filter("owner", "Payments")))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> {
                    assertThat(ex.getStatusCode().value()).isEqualTo(400);
                    assertThat(ex.getReason()).contains("cursor paging");
                });
        assertThat(findings.listByTenantPage(tenant, 0, 50, filter("severity", "HIGH")).items()).isEmpty();
    }

    // ---------------------------------------------------------------------------------------------------------

    private FindingsFilter filter(String groupField, String groupValue) {
        return new FindingsFilter(null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, groupField, groupValue, null, null, null, null, null);
    }

    private UUID host(String legacyOwnerTeam) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type, owner_team)
                VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST', ?)""", id, id.toString(), id.toString(), legacyOwnerTeam);
        return inventory.subjectForAsset(id).orElseThrow();
    }

    private UUID ownedHost(UUID team, String legacyOwnerTeam) {
        UUID subject = host(legacyOwnerTeam);
        claims.recordClaim(new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, "cmdb:" + subject, "v1", "sn",
                Instant.now(), null, null, null, "sn"));
        resolution.resolveSubject(subject, "test");
        return subject;
    }

    private UUID finding(UUID subject) {
        UUID asset = jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?)""",
                id, tenant.getId(), "S-" + id.toString().substring(0, 8), asset, subject, vulnerability.getId());
        return id;
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
