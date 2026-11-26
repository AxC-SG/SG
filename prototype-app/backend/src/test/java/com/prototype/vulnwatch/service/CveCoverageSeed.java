package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.service.CveOwnershipCoverageService.CoverageBucket;
import com.prototype.vulnwatch.service.CveOwnershipCoverageService.CveOwnershipCoverage;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Bulk seed for the CVE ownership coverage SLO tests (Release 3 C2): a phase-0A-shaped topology, not a flat one.
 *
 * <p>25,000 hosts x 4 occurrences = 100,000 findings for one CVE. Hosts hang under 200 applications through
 * OWNERSHIP_PARENT edges; applications hang under 40 portfolios and portfolios under 20 org units, so a host resolves
 * its owner three hops up (host, application, portfolio, org). The 20 org units carry the direct assignments (one real
 * claim each), 1 application in 7 carries its own assignment that overrides the org (depth 1), 4% of hosts are owned
 * directly (depth 0), 2% of hosts are in CONFLICT (two claims, two teams) and 10% have no parent and no claim (UNOWNED).
 * Every direct assignment has its own claim row. Every twentieth occurrence is suppressed.
 */
final class CveCoverageSeed {

    /** Hosts carrying findings, and occurrences (findings) per host: 25,000 x 4 and 100,000 x 1 both total 100,000. */
    record Shape(int hosts, int perHost) {
        int occurrences() { return hosts * perHost; }
        int unownedHosts() { return hosts / 10; }
        int conflictHosts() { return hosts / 50; }
    }

    static final Shape WIDE = new Shape(25_000, 4);
    /** Worst case for the live walk: every occurrence is its own subject. */
    static final Shape FLAT = new Shape(100_000, 1);

    static final int APPS = 200;
    static final int PORTFOLIOS = 40;
    static final int ORGS = 20;

    private CveCoverageSeed() { }

    /**
     * Latency budget for the coverage p95. The performance lane (performance-governance.yml) passes the real budget,
     * {@code -Downership.perf.budget-ms=1000}, on its own runner. Pull-request CI keeps the scale and plan checks but only
     * a loose regression ceiling, because shared runners vary two to three times in speed.
     */
    static long budgetMs() {
        return Long.getLong("ownership.perf.budget-ms", 5_000L);
    }

    /** Timed runs per measurement: 20 in the performance lane ({@code -Downership.perf.runs=20}), 5 by default. */
    static int runs() {
        return Integer.getInteger("ownership.perf.runs", 5);
    }

    /** Nearest-rank p95 of sorted timings: run 19 of 20, or the slowest of 5. */
    static long p95(List<Long> sortedMillis) {
        return sortedMillis.get(Math.max(0, (int) Math.ceil(sortedMillis.size() * 0.95) - 1));
    }

    /**
     * Asserts the coverage buckets that {@link #seed} produces. It lives here, not on a test class, so that calling it
     * never initializes a test class whose static field provisions (drops and recreates) its own database.
     */
    static void assertSeededShape(CveOwnershipCoverage result, Shape shape) {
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

    static void seed(JdbcTemplate jdbc, UUID tenantId, UUID vulnerabilityId, List<UUID> teams, Shape shape) {
        int hostCount = shape.hosts();
        String team = "ARRAY[" + String.join(",", teams.stream().map(t -> "'" + t + "'::uuid").toList()) + "]";
        UUID uploadAsset = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                uploadAsset, uploadAsset.toString(), uploadAsset.toString());
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, status, original_filename, uploaded_at) VALUES (?, ?, 'CYCLONEDX', 'SUCCESS', 'b.json', now())",
                upload, uploadAsset);
        jdbc.update("""
                INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type)
                SELECT md5('asset' || g)::uuid, 'HIGH', now(), 'perf-' || g, 'perf-' || g, 'ACTIVE', 'HOST' FROM generate_series(1, ?) g""", hostCount);

        // Subjects: hosts, then the three parent tiers.
        jdbc.update("""
                INSERT INTO ownership_subject (id, subject_type, source_object_id, context_key)
                SELECT md5('subject' || g)::uuid, 'HOST', 'asset-' || g, '' FROM generate_series(1, ?) g""", hostCount);
        jdbc.update("""
                INSERT INTO ownership_subject (id, subject_type, source_object_id, context_key)
                SELECT md5('app' || g)::uuid, 'APPLICATION', 'app-' || g, '' FROM generate_series(1, ?) g""", APPS);
        jdbc.update("""
                INSERT INTO ownership_subject (id, subject_type, source_object_id, context_key)
                SELECT md5('portfolio' || g)::uuid, 'APPLICATION', 'portfolio-' || g, '' FROM generate_series(1, ?) g""", PORTFOLIOS);
        jdbc.update("""
                INSERT INTO ownership_subject (id, subject_type, source_object_id, context_key)
                SELECT md5('org' || g)::uuid, 'APPLICATION', 'org-' || g, '' FROM generate_series(1, ?) g""", ORGS);
        // Each bulk insert below is checked against foreign keys into the rows just loaded. Without statistics the planner
        // treats those tables as empty and the per-row key checks scan them, which is quadratic: analyze before each one.
        jdbc.execute("ANALYZE assets, ownership_subject");
        jdbc.update("UPDATE assets SET ownership_subject_id = md5('subject' || substr(identifier, 6))::uuid WHERE identifier LIKE 'perf-%'");

        // Parent edges: host -> app (all but the unowned tenth and the conflicted fiftieth), app -> portfolio -> org.
        jdbc.update("""
                INSERT INTO ownership_subject_edge (id, child_subject_id, parent_subject_id, created_by)
                SELECT gen_random_uuid(), md5('subject' || g)::uuid, md5('app' || (1 + abs(hashtext(g::text)) %% %d))::uuid, 'seed'
                  FROM generate_series(1, ?) g WHERE g %% 10 <> 0 AND g %% 50 <> 1""".formatted(APPS), hostCount);
        jdbc.update("""
                INSERT INTO ownership_subject_edge (id, child_subject_id, parent_subject_id, created_by)
                SELECT gen_random_uuid(), md5('app' || g)::uuid, md5('portfolio' || (1 + g %% %d))::uuid, 'seed' FROM generate_series(1, ?) g""".formatted(PORTFOLIOS), APPS);
        jdbc.update("""
                INSERT INTO ownership_subject_edge (id, child_subject_id, parent_subject_id, created_by)
                SELECT gen_random_uuid(), md5('portfolio' || g)::uuid, md5('org' || (1 + g %% %d))::uuid, 'seed' FROM generate_series(1, ?) g""".formatted(ORGS), PORTFOLIOS);

        // Direct assignments, each with its own claim.
        direct(jdbc, team, "md5('org' || g)::uuid", "(" + team + ")[1 + g %% 20]", ORGS, "true");
        direct(jdbc, team, "md5('app' || g)::uuid", "(" + team + ")[1 + (g * 3) %% 20]", APPS, "g %% 7 = 0");
        direct(jdbc, team, "md5('subject' || g)::uuid", "(" + team + ")[1 + (g * 7) %% 20]", hostCount, "g %% 25 = 2");
        conflicts(jdbc, team, hostCount);
        jdbc.execute("ANALYZE assets, sbom_uploads, ownership_subject_edge, ownership_claim, ownership_assignment");

        // The two inventory row triggers (correlation scheduling and the software rollup mark) cost about 44 s per 100,000
        // rows, which made these read-path tests mostly setup. Nothing here reads what they write, so they are off for this
        // one bulk insert only. The test user owns the tenant tables, so it may disable their user triggers.
        jdbc.execute("ALTER TABLE inventory_components DISABLE TRIGGER USER");
        try {
            jdbc.update("""
                    INSERT INTO inventory_components (id, component_status, ecosystem, ingested_at, last_observed_at, package_name, purl, version, asset_id, sbom_upload_id)
                    SELECT md5('component' || a || '-' || c)::uuid, 'ACTIVE', 'npm', now(), now(), 'pkg' || c, 'pkg:npm/pkg' || c || '@1.0.0', '1.0.0',
                           md5('asset' || a)::uuid, ?
                      FROM generate_series(1, ?) a CROSS JOIN generate_series(1, ?) c""", upload, hostCount, shape.perHost());
        } finally {
            jdbc.execute("ALTER TABLE inventory_components ENABLE TRIGGER USER");
        }
        jdbc.execute("ANALYZE inventory_components");
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, vulnerability_id, asset_id, component_id, ownership_subject_id)
                SELECT md5('finding' || a || '-' || c)::uuid, ?, now(), now(), 'AUTOMATIC', 'P-' || a || '-' || c, 'CPE', 7.0, 0.9,
                       CASE WHEN c = ? AND a % 5 = 0 THEN 'SUPPRESSED' ELSE 'OPEN' END, 'VULNERABILITY', ?, md5('asset' || a)::uuid,
                       md5('component' || a || '-' || c)::uuid, md5('subject' || a)::uuid
                  FROM generate_series(1, ?) a CROSS JOIN generate_series(1, ?) c""", tenantId, shape.perHost(), vulnerabilityId, hostCount, shape.perHost());
        jdbc.update("UPDATE findings SET exception_type = CASE WHEN id::text < '8' THEN 'FALSE_POSITIVE' ELSE 'ACCEPTED_RISK' END WHERE status = 'SUPPRESSED'");
        // Callers fill the effective cache straight after seeding; against stale statistics that fill took over a minute.
        jdbc.execute("ANALYZE findings");
    }

    private static void direct(JdbcTemplate jdbc, String team, String subject, String teamExpr, int count, String where) {
        jdbc.update("""
                WITH d AS (SELECT %s AS sid, %s AS tid FROM generate_series(1, ?) g WHERE %s),
                c AS (
                    INSERT INTO ownership_claim (id, subject_id, team_id, source_kind, priority_class, source_ref, idempotency_key, producer_version, observed_at, actor)
                    SELECT md5('claim' || sid || tid)::uuid, sid, tid, 'SERVICENOW', 'SERVICENOW', 'cmdb:' || sid, 'seed:' || sid || tid, 'v1', now() - interval '1 hour', 'seed' FROM d
                    RETURNING id, subject_id)
                INSERT INTO ownership_assignment (id, subject_id, status, team_id, winning_claim_id, winning_priority, winning_source_kind, reason,
                    resolver_version, input_watermark, resolved_at)
                SELECT gen_random_uuid(), d.sid, 'OWNED', d.tid, c.id, 2, 'SERVICENOW', 'DIRECT', 1, repeat('0', 64), now() FROM d JOIN c ON c.subject_id = d.sid
                """.formatted(subject.replace("%%", "%"), teamExpr.replace("%%", "%"), where.replace("%%", "%")), count);
    }

    private static void conflicts(JdbcTemplate jdbc, String team, int hostCount) {
        String t1 = "(" + team + ")[1 + (g * 11) % 20]";
        String t2 = "(" + team + ")[1 + (g * 11 + 1) % 20]";
        jdbc.update("""
                WITH d AS (SELECT md5('subject' || g)::uuid AS sid, %s AS t1, %s AS t2 FROM generate_series(1, ?) g WHERE g %% 50 = 1)
                INSERT INTO ownership_claim (id, subject_id, team_id, source_kind, priority_class, source_ref, idempotency_key, producer_version, observed_at, actor)
                SELECT md5('claim' || sid || t)::uuid, sid, t, 'SERVICENOW', 'SERVICENOW', 'cmdb:' || sid || ':' || t, 'seed:' || sid || t, 'v1', now() - interval '1 hour', 'seed'
                  FROM d CROSS JOIN LATERAL (VALUES (t1), (t2)) v(t)
                """.formatted(t1, t2).replace("%%", "%"), hostCount);
        jdbc.update("""
                INSERT INTO ownership_assignment (id, subject_id, status, team_id, winning_claim_id, winning_priority, winning_source_kind, conflict_team_ids, reason,
                    resolver_version, input_watermark, resolved_at)
                SELECT gen_random_uuid(), md5('subject' || g)::uuid, 'CONFLICT', NULL, NULL, 2, 'SERVICENOW', ARRAY[%s, %s], 'CONFLICT', 1, repeat('0', 64), now()
                  FROM generate_series(1, ?) g WHERE g %% 50 = 1""".formatted(t1, t2).replace("%%", "%"), hostCount);
    }
}
