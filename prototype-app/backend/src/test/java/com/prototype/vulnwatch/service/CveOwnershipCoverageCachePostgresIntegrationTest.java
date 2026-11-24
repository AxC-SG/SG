package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.CveOwnershipCoverageService.CveOwnershipCoverage;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipEffectiveCacheService;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The coverage SLO with {@code ownership_effective_cache} enabled (Release 3 C2): same seed as the live-walk run. */
@PostgresIntegrationTest
class CveOwnershipCoverageCachePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("cve_coverage_cache");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.campaigns", () -> "*");
        registry.add("app.ownership.effective-cache.enabled", () -> "true");
    }

    @Autowired private CveOwnershipCoverageService coverage;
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
        String slug = "covc-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", tenant.getId()));
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Coverage cache test CVE");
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
    void cacheOnMissingRowCountsAsStaleNotUnowned() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID subject = host();
        claims.recordClaim(new ClaimRequest(subject, payments, null, "SERVICENOW", "SERVICENOW", null, "cmdb:one", "v1", "sn",
                Instant.now(), null, null, null, "sn"));
        finding(subject);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_effective_cache WHERE subject_id = ?", Integer.class, subject))
                .as("no cache row yet").isZero();

        CveOwnershipCoverage before = coverage.coverage(tenant, vulnerability.getExternalId());
        assertThat(before.buckets()).as("an owned-but-uncached subject is neither TEAM nor UNOWNED").isEmpty();
        assertThat(before.staleCount()).isEqualTo(1);

        cache.expandBatch(100);
        CveOwnershipCoverage after = coverage.coverage(tenant, vulnerability.getExternalId());
        assertThat(after.staleCount()).isZero();
        assertThat(after.buckets()).singleElement().satisfies(b -> {
            assertThat(b.bucket()).isEqualTo("TEAM");
            assertThat(b.teamId()).isEqualTo(payments);
        });
    }

    @Test
    void cacheOnInvalidatedRowCountsAsStale() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID subject = host();
        claims.recordClaim(new ClaimRequest(subject, payments, null, "SERVICENOW", "SERVICENOW", null, "cmdb:one", "v1", "sn",
                Instant.now(), null, null, null, "sn"));
        finding(subject);
        cache.expandBatch(100);
        assertThat(coverage.coverage(tenant, vulnerability.getExternalId()).staleCount()).isZero();

        cache.enqueue(subject, "ASSIGNMENT_CHANGED");
        cache.expandBatch(100);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_effective_cache WHERE subject_id = ? AND invalidated_at IS NOT NULL",
                Integer.class, subject)).as("the row is invalidated").isEqualTo(1);
        CveOwnershipCoverage invalidated = coverage.coverage(tenant, vulnerability.getExternalId());
        assertThat(invalidated.buckets()).isEmpty();
        assertThat(invalidated.staleCount()).isEqualTo(1);

        cache.refreshBatch(100);
        CveOwnershipCoverage refreshed = coverage.coverage(tenant, vulnerability.getExternalId());
        assertThat(refreshed.staleCount()).isZero();
        assertThat(refreshed.buckets()).singleElement().extracting(b -> b.teamId()).isEqualTo(payments);
    }

    private UUID host() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, id.toString(), id.toString());
        return inventory.subjectForAsset(id).orElseThrow();
    }

    private void finding(UUID subject) {
        UUID asset = jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?)""",
                id, tenant.getId(), "S-" + id.toString().substring(0, 8), asset, subject, vulnerability.getId());
    }

    @Test
    void coverageAt100kOccurrencesWithEffectiveCacheUnderOneSecond() {
        assertThat(measure(CveCoverageSeed.WIDE, true)).as("cache on, 25,000 hosts x 4").isLessThan(1000);
    }

    @Test
    void coverageWithOneSubjectPerOccurrenceWithEffectiveCacheUnderOneSecond() {
        assertThat(measure(CveCoverageSeed.FLAT, false)).as("cache on, 100,000 hosts x 1").isLessThan(1000);
    }

    private long measure(CveCoverageSeed.Shape shape, boolean explain) {
        List<UUID> perfTeams = new ArrayList<>();
        for (int i = 0; i < 20; i++) perfTeams.add(teams.createTeam("Perf " + i, null, null, "admin").id());
        CveCoverageSeed.seed(jdbc, tenant.getId(), vulnerability.getId(), perfTeams, shape);
        // Bulk equivalent of the cache writer's initial fill (insertMissing): every active subject's live result, once.
        // The per-subject service loop is covered by OwnershipEffectiveCachePostgresIntegrationTest and is far too slow to seed 100k rows.
        long fillStart = System.nanoTime();
        jdbc.update("""
                INSERT INTO ownership_effective_cache (tenant_id, subject_id, ownership_status, owner_team_id, origin_subject_id, assignment_id,
                    origin_assignment_version, inheritance_path, inheritance_depth, refreshed_at)
                SELECT s.tenant_id, s.id, e.ownership_status, CASE WHEN e.ownership_status = 'OWNED' THEN e.owner_team_id END,
                       e.ownership_origin_subject_id, e.ownership_assignment_id, a.version, e.inheritance_path, e.inheritance_depth, clock_timestamp()
                  FROM ownership_subject s CROSS JOIN LATERAL ownership_effective_for(s.id) e
                  LEFT JOIN ownership_assignment a ON a.id = e.ownership_assignment_id
                 WHERE s.lifecycle_status = 'ACTIVE'""");
        System.out.println("COVERAGE_CACHE_FILL ms=" + (System.nanoTime() - fillStart) / 1_000_000 + " backlog=" + cache.backlog());
        assertThat(cache.backlog().missingRows()).isZero();
        jdbc.execute("ANALYZE");

        CveOwnershipCoverage cached = coverage.coverage(tenant, vulnerability.getExternalId());
        CveOwnershipCoveragePostgresIntegrationTest.assertSeededShape(cached, shape);

        List<Long> millis = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            long start = System.nanoTime();
            coverage.coverage(tenant, vulnerability.getExternalId());
            millis.add((System.nanoTime() - start) / 1_000_000);
        }
        Collections.sort(millis);
        long p95 = millis.get(18);
        System.out.println("COVERAGE_SLO cache=on shape=" + shape + " runs=" + millis + " p95Ms=" + p95);
        if (explain) {
            System.out.println("COVERAGE_EXPLAIN_BEGIN");
            jdbc.queryForList("EXPLAIN (ANALYZE, BUFFERS) " + OwnershipReadAdapter.coverageSql(true, true), String.class, vulnerability.getExternalId())
                    .forEach(System.out::println);
            System.out.println("COVERAGE_EXPLAIN_END");
        }
        return p95;
    }
}
