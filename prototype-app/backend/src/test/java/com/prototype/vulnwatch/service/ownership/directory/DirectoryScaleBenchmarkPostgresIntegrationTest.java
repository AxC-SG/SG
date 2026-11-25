package com.prototype.vulnwatch.service.ownership.directory;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.DirectoryService;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedGroup;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedIdentity;
import com.prototype.vulnwatch.service.ownership.EntraSourceRequest;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderSync.RunResult;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;

/**
 * Scale benchmark for the directory sync (Task D5, MVP §13), with a fake provider. With {@code -Ddirectory.perf=true} it
 * loads a baseline of {@code directory.perf.users} people (default 20,000; the qualification run uses 300,000). Without it,
 * every normal run executes the same path at 500 people as a smoke test, because CI rejects skipped integration tests.
 * It loads the baseline while a reader thread searches people and groups, then runs
 * one incremental round over 1% changed people. It prints, and writes to {@code target/directory-scale-benchmark.txt}:
 * baseline duration and throughput, the search latency observed during the load (p50, p95, max), and the incremental
 * duration, which is the freshness the sync adds on top of its five-minute schedule.
 *
 * <pre>mvn -Ppostgres-it verify -Dtest=NoSuchTest -Dsurefire.failIfNoSpecifiedTests=false \
 *   -Dit.test=DirectoryScaleBenchmarkPostgresIntegrationTest -Ddirectory.perf=true -Ddirectory.perf.users=300000</pre>
 */
@PostgresIntegrationTest
class DirectoryScaleBenchmarkPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_dir_perf");
    private static final String[] FIRST = {"Ada", "Alan", "Alice", "Amir", "Anna", "Ben", "Bob", "Carla", "Carol", "Chen", "Dana", "Dave", "Elena", "Erin", "Farid", "Fiona"};
    private static final String[] LAST = {"Lovelace", "Turing", "Smith", "Jones", "Byte", "Coder", "Hopper", "Knuth", "Wirth", "Dijkstra", "Ritchie", "Thompson"};

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.entra.directory-enabled", () -> "true");
    }

    @Autowired private DirectoryProviderSync engine;
    @Autowired private IdentitySourceService sources;
    @Autowired private DirectoryService directory;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;
    @TestBean private OutboundHostPolicy hostPolicy;

    static OutboundHostPolicy hostPolicy() {
        return OutboundHostPolicy.forTests();
    }

    @Test
    void baselineLoadAndIncrementalFreshnessWithSearchRunningAlongside() throws Exception {
        int users = Integer.getInteger("directory.perf.users", Boolean.getBoolean("directory.perf") ? 20_000 : 500);
        String slug = "dir-perf-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        Tenant tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        UUID source = sources.create(new EntraSourceRequest("Bench Entra", "11111111-2222-3333-4444-555555555555",
                "22222222-2222-3333-4444-555555555555", "s3cret", null, null, null), "admin").id();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", source);
        FakeDirectory fake = new FakeDirectory(source, users);

        List<Double> readMillis = Collections.synchronizedList(new ArrayList<>());
        AtomicBoolean loading = new AtomicBoolean(true);
        Thread reader = new Thread(() -> {
            TenantContext.setCurrentTenantId(tenant.getId());
            TenantContext.setCurrentSchemaName(tenant.getSchemaName());
            int n = 0;
            while (loading.get()) {
                long started = System.nanoTime();
                if (n++ % 2 == 0) directory.searchUsers(FIRST[n % FIRST.length].substring(0, 3) + " " + LAST[n % LAST.length].substring(0, 3), 50);
                else directory.searchGroups("team", 50);
                readMillis.add((System.nanoTime() - started) / 1e6);
                try {
                    Thread.sleep(20);
                } catch (InterruptedException interrupted) {
                    return;
                }
            }
        }, "directory-perf-reader");
        reader.start();

        Instant baselineStart = Instant.now();
        RunResult baseline = engine.runSource(tenant, source, fake, true, Duration.ofHours(4)).orElseThrow();
        // A load that proposes 10,000 changes or more in one table trips the absolute anomaly gate by design (plan §12.3): the
        // admin approves by resuming, and the next run skips the check for the held tables. Memberships can only be counted
        // once the people are linked, so a large first load needs more than one approval. All runs are in the baseline time.
        StringBuilder heldTables = new StringBuilder();
        int approvals = 0;
        while ("PARTIAL".equals(baseline.state()) && approvals < 5) {
            heldTables.append(heldTables.length() == 0 ? "" : "; ").append(String.join(",", baseline.anomalyTables()));
            sources.resume(source, "admin");
            approvals++;
            baseline = engine.runSource(tenant, source, fake, true, Duration.ofHours(4)).orElseThrow();
        }
        Duration baselineTime = Duration.between(baselineStart, Instant.now());
        loading.set(false);
        reader.join();
        assertThat(baseline.state()).as("held tables after approval: %s", baseline.anomalyTables()).isEqualTo("APPLIED");

        fake.changeOnePercent();
        jdbc.update("UPDATE identity_import_run SET created_at = created_at - interval '2 days' WHERE source_id = ?", source);
        Instant incrementalStart = Instant.now();
        RunResult incremental = engine.runSource(tenant, source, fake, true, Duration.ofHours(4)).orElseThrow();
        Duration incrementalTime = Duration.between(incrementalStart, Instant.now());
        assertThat(incremental.state()).isEqualTo("APPLIED");

        List<Double> sorted = new ArrayList<>(readMillis);
        Collections.sort(sorted);
        double p50 = sorted.isEmpty() ? 0 : sorted.get(sorted.size() / 2);
        double p95 = sorted.isEmpty() ? 0 : sorted.get((int) Math.min(sorted.size() - 1, Math.ceil(sorted.size() * 0.95) - 1));
        double max = sorted.isEmpty() ? 0 : sorted.get(sorted.size() - 1);
        String report = String.format("""
                directory scale benchmark (fake provider, local PostgreSQL)
                users=%d groups=%d
                baseline (%d approvals of held tables [%s] included): state=%s created=%d rejected=%d duration=%ds throughput=%.0f rows/s
                reads during the baseline (searchUsers and searchGroups every 20 ms): samples=%d p50=%.1f ms p95=%.1f ms max=%.1f ms
                incremental (1%% of people changed): state=%s updated=%d duration=%ds
                incremental freshness = schedule 300 s + run %d s (SLO: 95%% within schedule + 900 s)
                """, users, users / 10, approvals, heldTables, baseline.state(), baseline.counts().created(), baseline.counts().rejected(), baselineTime.toSeconds(),
                (double) users / Math.max(1, baselineTime.toSeconds()), sorted.size(), p50, p95, max, incremental.state(),
                incremental.counts().updated(), incrementalTime.toSeconds(), incrementalTime.toSeconds());
        System.out.println(report);
        Files.writeString(Path.of("target", "directory-scale-benchmark.txt"), report);
    }

    /** An in-memory provider: users and groups paged by offset; an incremental round returns only changed people. */
    private static final class FakeDirectory implements DirectoryProviderClient {
        private static final int PAGE = 999;
        private final UUID sourceId;
        private final int users;
        private final Set<Integer> changed = new java.util.HashSet<>();

        FakeDirectory(UUID sourceId, int users) {
            this.sourceId = sourceId;
            this.users = users;
        }

        void changeOnePercent() {
            changed.clear();
            for (int i = 1; i <= users; i += 100) changed.add(i);
        }

        @Override public String kind() { return "ENTRA"; }
        @Override public String actor() { return "system:entra-directory-sync"; }
        @Override public List<String> tables() { return List.of("users", "groups"); }

        @Override
        public Set<RowKind> emits(String table) {
            return "users".equals(table) ? Set.of(RowKind.USER) : Set.of(RowKind.GROUP, RowKind.MEMBERSHIP);
        }

        @Override
        public Connection connect(UUID id) {
            return new Connection(Map.of(), Map.of());
        }

        @Override
        public Page fetch(Connection c, String table, ProviderCursor from, boolean complete) {
            int offset = from == null ? 0 : Integer.parseInt(from.token());
            List<ObservedRow> rows = new ArrayList<>();
            int total = "users".equals(table) ? users : Math.max(1, users / 10);
            int end = Math.min(total, offset + PAGE);
            for (int i = offset + 1; i <= end; i++) {
                if ("users".equals(table)) {
                    if (!complete && !changed.contains(i)) continue;
                    String name = FIRST[i % FIRST.length] + " " + LAST[(i / FIRST.length) % LAST.length] + (changed.contains(i) ? " Jr " : " ") + i;
                    rows.add(new ObservedUserRow(new ObservedIdentity(sourceId, "u" + i, name, "user" + i + "@bench.test", "user" + i + "@bench.test",
                            null, true), null));
                } else if (complete || changed.contains(i)) {
                    rows.add(new ObservedGroupRow(new ObservedGroup(sourceId, "g" + i, "Team " + i, true)));
                    for (int k = 0; k < 10; k++) rows.add(new ObservedMembershipRow("g" + i, "u" + (1 + ((long) i * 10 + k) % users)));
                }
            }
            return new Page(rows, new ProviderCursor(table, Integer.toString(end)), end >= total, false);
        }

        @Override
        public Map<String, Object> encodeCursor(ProviderCursor cursor) {
            return Map.of("token", cursor.token());
        }

        @Override
        public java.util.Optional<ProviderCursor> decodeCursor(String table, JsonNode entry) {
            return java.util.Optional.empty();
        }
    }
}
