package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.CveOwnershipCoverageService.CoverageBucket;
import com.prototype.vulnwatch.service.CveOwnershipCoverageService.CveOwnershipCoverage;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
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
import org.springframework.web.server.ResponseStatusException;

/** Real-PostgreSQL proof for the CVE ownership coverage read (Release 3 C2, MVP §11 test 12 and §13 SLO). */
@PostgresIntegrationTest
class CveOwnershipCoveragePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("cve_coverage");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.campaigns", () -> "*");
    }

    @Autowired private CveOwnershipCoverageService coverage;
    @Autowired private TeamNamespaceService teams;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        tenant = newTenant();
        authority(tenant, "CORE", "CANONICAL");
        enter(tenant);
        vulnerability = vulnerability();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void groupsByTeamIdNotName() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID a = host();
        UUID b = host();
        own(a, payments);
        own(b, payments);
        finding(a, "OPEN", null);
        finding(b, "OPEN", null);
        UUID other = teams.createTeam("Platform", null, null, "admin").id();
        UUID c = host();
        own(c, other);
        finding(c, "OPEN", null);

        assertThat(coverage.coverage(tenant, vulnerability.getExternalId()).buckets()).hasSize(2);
        teams.renameTeam(payments, "Payments Engineering", teams.team(payments).orElseThrow().version(), "admin");

        CveOwnershipCoverage result = coverage.coverage(tenant, vulnerability.getExternalId());
        assertThat(result.canonical()).isTrue();
        assertThat(result.buckets()).hasSize(2);
        CoverageBucket renamed = bucket(result, "TEAM", payments);
        assertThat(renamed.teamName()).isEqualTo("Payments Engineering");
        assertThat(renamed.assets()).isEqualTo(2);
        assertThat(renamed.occurrences()).isEqualTo(2);
        assertThat(renamed.openFindings()).isEqualTo(2);
    }

    @Test
    void unownedAndConflictSeparate() {
        UUID one = teams.createTeam("One", null, null, "admin").id();
        UUID two = teams.createTeam("Two", null, null, "admin").id();
        UUID conflicted = host();
        claim(conflicted, one, "cmdb:one");
        claim(conflicted, two, "cmdb:two");
        UUID unowned = host();
        finding(conflicted, "OPEN", null);
        finding(unowned, "OPEN", null);
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', 'U-1', 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?)""",
                UUID.randomUUID(), tenant.getId(), assetOf(unowned), vulnerability.getId());

        CveOwnershipCoverage result = coverage.coverage(tenant, vulnerability.getExternalId());

        assertThat(result.buckets()).extracting(CoverageBucket::bucket).containsExactlyInAnyOrder("CONFLICT", "UNOWNED");
        assertThat(bucket(result, "CONFLICT", null).openFindings()).isEqualTo(1);
        CoverageBucket unownedBucket = bucket(result, "UNOWNED", null);
        assertThat(unownedBucket.openFindings()).as("an unlinked finding is UNOWNED and is not linked by this read").isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings WHERE ownership_subject_id IS NULL", Integer.class)).isEqualTo(1);
    }

    @Test
    void legacyDomainShowsPendingMigrationNotUnowned() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID a = host();
        own(a, payments);
        finding(a, "OPEN", null);
        jdbc.update("UPDATE findings SET owner_group = 'Legacy Payments Group'");
        authority(tenant, "CORE", "LEGACY");

        CveOwnershipCoverage result = coverage.coverage(tenant, vulnerability.getExternalId());

        assertThat(result.canonical()).isFalse();
        assertThat(result.buckets()).hasSize(1);
        CoverageBucket only = result.buckets().get(0);
        assertThat(only.bucket()).isEqualTo("PENDING_MIGRATION");
        assertThat(only.teamId()).isNull();
        assertThat(only.teamName()).isEqualTo("Legacy Payments Group");
        assertThat(only.openFindings()).isEqualTo(1);
    }

    @Test
    void liveStaleOwnerClaimCountsInStaleCount() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID fresh = host();
        UUID stale = host();
        claims.recordClaim(new ClaimRequest(fresh, payments, null, "SERVICENOW", "SERVICENOW", null, "cmdb:fresh", "v1", "sn",
                Instant.now(), null, null, null, "sn"));
        claims.recordClaim(new ClaimRequest(stale, payments, null, "SERVICENOW", "SERVICENOW", null, "cmdb:stale", "v1", "sn",
                Instant.now().minusSeconds(7200), Instant.now().minusSeconds(3600), null, null, "sn"));
        finding(fresh, "OPEN", null);
        finding(stale, "OPEN", null);

        CveOwnershipCoverage result = coverage.coverage(tenant, vulnerability.getExternalId());

        assertThat(result.staleCount()).as("only the finding whose claim went stale").isEqualTo(1);
        assertThat(bucket(result, "TEAM", payments).openFindings()).isEqualTo(2);
    }

    @Test
    void exceptionStatesCounted() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID a = host();
        own(a, payments);
        finding(a, "OPEN", null);
        finding(a, "SUPPRESSED", "FALSE_POSITIVE");
        finding(a, "SUPPRESSED", "FALSE_POSITIVE");
        finding(a, "SUPPRESSED", "ACCEPTED_RISK");
        finding(a, "SUPPRESSED", "DEFERRED");

        CoverageBucket team = bucket(coverage.coverage(tenant, vulnerability.getExternalId()), "TEAM", payments);

        assertThat(team.openFindings()).isEqualTo(1);
        assertThat(team.exceptionStates()).containsEntry("FALSE_POSITIVE", 2).containsEntry("ACCEPTED_RISK", 1)
                .containsEntry("SUPPRESSED", 1).doesNotContainKey("OPEN");
    }

    @Test
    void otherTenantCveCoverageIs404OrEmpty() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID a = host();
        own(a, payments);
        finding(a, "OPEN", null);
        Tenant elsewhere = newTenant();
        authority(elsewhere, "CORE", "CANONICAL");
        enter(elsewhere);

        CveOwnershipCoverage foreign = coverage.coverage(elsewhere, vulnerability.getExternalId());
        assertThat(foreign.buckets()).as("another tenant's findings never appear").isEmpty();
        assertThat(foreign.staleCount()).isZero();
        assertThatThrownBy(() -> coverage.coverage(elsewhere, "CVE-2099-NOSUCH"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(404));
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", elsewhere.getId()));
    }

    @Test
    void coverageAt100kOccurrencesUnderOneSecond() {
        long p95 = measure(CveCoverageSeed.WIDE, true);
        assertThat(p95).as("coverage p95 over 20 runs, ms (cache off, 25,000 hosts x 4)").isLessThan(1000);
    }

    /** Every occurrence is its own subject: the live walk's worst case. Recorded, not gated; the cache run gates it. */
    @Test
    void coverageWithOneSubjectPerOccurrenceIsMeasured() {
        long p95 = measure(CveCoverageSeed.FLAT, true);
        assertThat(p95).isPositive();
    }

    private long measure(CveCoverageSeed.Shape shape, boolean explain) {
        List<UUID> perfTeams = new ArrayList<>();
        for (int i = 0; i < 20; i++) perfTeams.add(teams.createTeam("Perf " + i, null, null, "admin").id());
        CveCoverageSeed.seed(jdbc, tenant.getId(), vulnerability.getId(), perfTeams, shape);
        jdbc.execute("ANALYZE");

        coverage.coverage(tenant, vulnerability.getExternalId());
        List<Long> millis = new ArrayList<>();
        CveOwnershipCoverage last = null;
        for (int i = 0; i < 20; i++) {
            long start = System.nanoTime();
            last = coverage.coverage(tenant, vulnerability.getExternalId());
            millis.add((System.nanoTime() - start) / 1_000_000);
        }
        Collections.sort(millis);
        long p95 = millis.get(18);
        System.out.println("COVERAGE_SLO cache=off shape=" + shape + " runs=" + millis + " p95Ms=" + p95);
        if (explain) {
            System.out.println("COVERAGE_EXPLAIN_BEGIN");
            jdbc.queryForList("EXPLAIN (ANALYZE, BUFFERS) " + OwnershipReadAdapter.coverageSql(true, false), String.class, vulnerability.getExternalId())
                    .forEach(System.out::println);
            System.out.println("COVERAGE_EXPLAIN_END");
        }
        assertSeededShape(last, shape);
        return p95;
    }

    static void assertSeededShape(CveOwnershipCoverage result, CveCoverageSeed.Shape shape) {
        assertThat(result.canonical()).isTrue();
        assertThat(result.buckets().stream().mapToInt(CoverageBucket::occurrences).sum()).isEqualTo(shape.occurrences());
        List<CoverageBucket> teamBuckets = result.buckets().stream().filter(b -> b.bucket().equals("TEAM")).toList();
        assertThat(teamBuckets).as("one bucket per owning team").hasSize(20);
        assertThat(teamBuckets.stream().mapToInt(CoverageBucket::assets).sum()).isEqualTo(shape.hosts() - shape.unownedHosts() - shape.conflictHosts());
        CoverageBucket conflict = result.buckets().stream().filter(b -> b.bucket().equals("CONFLICT")).findFirst().orElseThrow();
        assertThat(conflict.assets()).isEqualTo(shape.conflictHosts());
        CoverageBucket unowned = result.buckets().stream().filter(b -> b.bucket().equals("UNOWNED")).findFirst().orElseThrow();
        assertThat(unowned.assets()).isEqualTo(shape.unownedHosts());
        assertThat(result.buckets()).hasSize(22);
    }

    private CoverageBucket bucket(CveOwnershipCoverage result, String kind, UUID team) {
        return result.buckets().stream().filter(b -> b.bucket().equals(kind) && java.util.Objects.equals(b.teamId(), team)).findFirst().orElseThrow();
    }

    private UUID assetOf(UUID subject) {
        return jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
    }

    private void own(UUID subject, UUID team) {
        claim(subject, team, "cmdb:" + subject);
    }

    private UUID claim(UUID subject, UUID team, String ref) {
        return claims.recordClaim(new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, ref, "v1", "sn",
                Instant.now(), null, null, null, "sn")).claimId();
    }

    private UUID host() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, id.toString(), id.toString());
        return inventory.subjectForAsset(id).orElseThrow();
    }

    /** A finding for the CVE on the host's asset, with its own component occurrence. */
    private void finding(UUID subject, String status, String exceptionType) {
        UUID asset = assetOf(subject);
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, status, original_filename, uploaded_at) VALUES (?, ?, 'CYCLONEDX', 'SUCCESS', 'b.json', now())",
                upload, asset);
        UUID component = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO inventory_components (id, component_status, ecosystem, ingested_at, last_observed_at, package_name, purl, version, asset_id, sbom_upload_id)
                VALUES (?, 'ACTIVE', 'npm', now(), now(), 'pkg', 'pkg:npm/pkg@1.0.0', '1.0.0', ?, ?)""", component, asset, upload);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    exception_type, finding_kind, asset_id, component_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, ?, ?, 'VULNERABILITY', ?, ?, ?, ?)""",
                id, tenant.getId(), "C-" + id.toString().substring(0, 8), status, exceptionType, asset, component, subject, vulnerability.getId());
    }

    private Tenant newTenant() {
        String slug = "cov-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        return tenantService.resolveTenantUuid(created.getId());
    }

    private Vulnerability vulnerability() {
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Coverage test CVE");
        v.setDescriptionSnippet("test");
        v.setSeverity("HIGH");
        v.setCvssScore(8.5);
        v.setPublishedAt(Instant.now());
        v.setLastModifiedAt(Instant.now());
        return vulnerabilities.save(v);
    }

    private void authority(Tenant in, String domain, String state) {
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", in.getId(), domain, state));
    }

    private void enter(Tenant in) {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(in.getId());
        TenantContext.setCurrentSchemaName(in.getSchemaName());
    }
}
