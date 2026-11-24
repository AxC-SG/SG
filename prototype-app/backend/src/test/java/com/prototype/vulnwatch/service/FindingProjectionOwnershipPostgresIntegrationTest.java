package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.dto.FindingsFilter;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipEffectiveCacheService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Real-PostgreSQL proof for Ownership Release 3 F2 (findings wave on, effective cache on): the list's owner team and
 * status are joined from {@code ownership_effective_cache} at query time (never copied into the projection), the
 * free-text owner-group filter stops applying, the filter survives a team rename, and the team filter uses the cache's
 * team index on a 100,000-row tenant.
 */
@PostgresIntegrationTest
class FindingProjectionOwnershipPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("finding_projection_owner");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.findings", () -> "*");
        registry.add("app.ownership.effective-cache.enabled", () -> "true");
    }

    @Autowired private FindingProjectionQueryService projection;
    @Autowired private OwnershipEffectiveCacheService cache;
    @Autowired private com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter inventory;
    @Autowired private com.prototype.vulnwatch.service.ownership.OwnershipClaimService claims;
    @Autowired private com.prototype.vulnwatch.service.ownership.TeamNamespaceService teams;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        String slug = "fpo-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", tenant.getId()));
        enter();
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Projection owner test CVE");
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
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void projectionCarriesOwnerTeamAndStatus() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID owned = finding(ownedHost(payments), "Legacy Group A");
        UUID unowned = finding(host(), "Legacy Group B");
        cache.expandBatch(100);

        var rows = projection.loadRows(tenant, filter(null, null, null));
        assertThat(rows).filteredOn(r -> r.findingId().equals(owned)).singleElement().satisfies(r -> {
            assertThat(r.ownerTeamId()).isEqualTo(payments);
            assertThat(r.ownershipStatus()).isEqualTo("OWNED");
        });
        assertThat(rows).filteredOn(r -> r.findingId().equals(unowned)).singleElement().satisfies(r -> {
            assertThat(r.ownerTeamId()).isNull();
            assertThat(r.ownershipStatus()).isEqualTo("UNOWNED");
        });
    }

    @Test
    void ownerGroupFilterIgnoredWhenWaveOn() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID a = finding(ownedHost(payments), "Legacy Group A");
        UUID b = finding(host(), "Legacy Group B");
        cache.expandBatch(100);

        List<UUID> ids = projection.queryPage(tenant, filter("Legacy Group A", null, null), null, 50).findingIds();
        assertThat(ids).as("the free-text owner group no longer narrows the list").containsExactlyInAnyOrder(a, b);
        assertThat(projection.queryPage(tenant, filter(null, null, "no-such-support-group"), null, 50).findingIds())
                .as("nor does the support group").containsExactlyInAnyOrder(a, b);
    }

    @Test
    void teamRenameKeepsFilterResults() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID owned = finding(ownedHost(payments), null);
        finding(host(), null);
        cache.expandBatch(100);
        assertThat(projection.queryPage(tenant, filter(null, payments, null), null, 50).findingIds()).containsExactly(owned);
        assertThat(projection.groupCounts(tenant, filter(null, null, null), "owner")).extracting(b -> b.key()).contains("Payments");

        jdbc.update("UPDATE team SET name = 'Payments Platform' WHERE id = ?", payments);
        assertThat(projection.queryPage(tenant, filter(null, payments, null), null, 50).findingIds())
                .as("the filter is by stable team ID").containsExactly(owned);
        assertThat(projection.groupCounts(tenant, filter(null, null, null), "owner")).extracting(b -> b.key())
                .as("the group label follows the rename").contains("Payments Platform").doesNotContain("Payments");
    }

    @Test
    void queryPlanUsesIndex() {
        List<UUID> perfTeams = new ArrayList<>();
        for (int i = 0; i < 200; i++) perfTeams.add(teams.createTeam("Perf " + i, null, null, "admin").id());
        CveCoverageSeed.seed(jdbc, tenant.getId(), vulnerability.getId(), perfTeams, CveCoverageSeed.WIDE);
        jdbc.update("""
                INSERT INTO ownership_effective_cache (tenant_id, subject_id, ownership_status, owner_team_id, origin_subject_id, assignment_id,
                    origin_assignment_version, inheritance_path, inheritance_depth, refreshed_at)
                SELECT s.tenant_id, s.id, e.ownership_status, CASE WHEN e.ownership_status = 'OWNED' THEN e.owner_team_id END,
                       e.ownership_origin_subject_id, e.ownership_assignment_id, a.version, e.inheritance_path, e.inheritance_depth, clock_timestamp()
                  FROM ownership_subject s CROSS JOIN LATERAL ownership_effective_for(s.id) e
                  LEFT JOIN ownership_assignment a ON a.id = e.ownership_assignment_id
                 WHERE s.lifecycle_status = 'ACTIVE'""");
        assertThat(cache.backlog().missingRows()).isZero();
        // The shared seed spreads 100k findings over 20 teams, so one team owns about 4 percent of the table and the
        // planner is right to read it sequentially. Spread the cached owners over all 200 teams, a realistic tenant,
        // so a team filter selects well under 1 percent.
        String all = "ARRAY[" + String.join(",", perfTeams.stream().map(t -> "'" + t + "'::uuid").toList()) + "]";
        jdbc.update("UPDATE ownership_effective_cache SET owner_team_id = (" + all + ")[1 + abs(hashtext(subject_id::text)) % 200] WHERE owner_team_id IS NOT NULL");
        // Statistics first: the projection rebuild joins the 100k seeded findings and plans badly on an unanalyzed schema.
        jdbc.execute("ANALYZE");
        projection.ensureTenantProjection(tenant);
        jdbc.execute("ANALYZE");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM finding_list_projection", Long.class)).isEqualTo(100_000L);

        UUID team = perfTeams.get(3);
        long start = System.nanoTime();
        var page = projection.queryPage(tenant, filter(null, team, null), null, 50);
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertThat(page.findingIds()).isNotEmpty();

        List<String> plan = projection.explainFirstPage(tenant, filter(null, team, null), 50);
        System.out.println("FINDINGS_OWNER_FILTER_PLAN ms=" + millis + "\n" + String.join("\n", plan));
        String text = String.join("\n", plan);
        assertThat(text).as("the owner filter drives from the cache's team index").contains("ownership_effective_cache_team_idx");
        assertThat(text).doesNotContain("Seq Scan on ownership_effective_cache").doesNotContain("Seq Scan on findings");
    }

    // ---------------------------------------------------------------------------------------------------------

    private FindingsFilter filter(String ownerGroup, UUID teamId, String supportGroup) {
        return new FindingsFilter(null, null, null, null, null, null, null, null, null, null, null, null, ownerGroup, null, null, null, null,
                null, supportGroup, null, null, null, null, null, null, null, null, teamId, null);
    }

    private UUID host() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, id.toString(), id.toString());
        return inventory.subjectForAsset(id).orElseThrow();
    }

    private UUID ownedHost(UUID team) {
        UUID subject = host();
        claims.recordClaim(new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, "cmdb:" + subject, "v1", "sn",
                Instant.now(), null, null, null, "sn"));
        return subject;
    }

    private UUID finding(UUID subject, String ownerGroup) {
        UUID asset = jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id, owner_group)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?, ?)""",
                id, tenant.getId(), "S-" + id.toString().substring(0, 8), asset, subject, vulnerability.getId(), ownerGroup);
        return id;
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
