package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * Scale benchmark for linking (asset dedup requirements §12.1). Hosts come in groups of four sources (ServiceNow, SCCM,
 * Intune, BigFix): ServiceNow and SCCM share a serial (H3), and all four share a hostname and a MAC (H5); one host in
 * ten also reports a private IP.
 * Without options it runs 400 hosts as a smoke test; for the qualification numbers run
 * <pre>mvn -Ppostgres-it verify -Dit.test=AssetLinkingScaleBenchmarkPostgresIntegrationTest -Dasset.linking.perf.hosts=100000</pre>
 * and read the {@code asset_linking_benchmark} log line (first evaluation, then a steady-state re-evaluation).
 */
@PostgresIntegrationTest
@TestPropertySource(properties = {"spring.main.allow-circular-references=true", "app.asset-linking.enabled=false",
        "app.ai-artifact-groups.enabled=false"})
class AssetLinkingScaleBenchmarkPostgresIntegrationTest {

    private static final Logger LOG = LoggerFactory.getLogger(AssetLinkingScaleBenchmarkPostgresIntegrationTest.class);
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("asset_linking_perf");
    private static final int SEED_BATCH = 25_000;

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService tenantSchemaMigrationService;
    @Autowired private TenantWorkRunner runner;
    @Autowired private AssetLinkingService linking;
    @Autowired private JdbcTemplate jdbc;

    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;

    @Test
    void linksGroupsOfFourSourcesAtScale() {
        int hosts = Integer.getInteger("asset.linking.perf.hosts", 400) / 4 * 4;
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        Tenant tenant = tenantService.createTenant("Link perf " + suffix, "link-perf-" + suffix, "pilot", null);
        tenantSchemaMigrationService.provisionNewTenant(tenant);

        long seedStart = System.nanoTime();
        // Seed in batches so no single statement meets the statement timeout at 300k hosts.
        for (int from = 0; from < hosts; from += SEED_BATCH) {
            int start = from;
            int end = Math.min(hosts, from + SEED_BATCH);
            runner.runScoped(tenant, () -> {
                jdbc.update("""
                        INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type)
                        SELECT gen_random_uuid(), 'MEDIUM', now() - (g || ' seconds')::interval, 'perf:' || g, 'host-' || (g / 4), 'ACTIVE', 'HOST'
                          FROM generate_series(?, ? - 1) g
                        """, start, end);
                jdbc.update("""
                        INSERT INTO asset_identity_observation (asset_id, source_system, serial_number, bios_uuid, short_hostname,
                               mac_addresses, private_ips, observation_hash)
                        SELECT a.id,
                               (ARRAY['servicenow', 'sccm', 'patch-intune', 'patch-bigfix'])[(n % 4) + 1],
                               CASE WHEN n % 4 IN (0, 1) THEN 'sn-' || lpad((n / 4)::text, 9, '0') END,
                               CASE WHEN n % 4 = 2 THEN md5('bios' || (n / 4))::uuid::text END,
                               'host-' || (n / 4),
                               ARRAY[lpad(to_hex(n / 4 + 4096), 12, '0')],
                               CASE WHEN n % 40 = 3 THEN ARRAY[('10.' || ((n / 4) / 65536 % 256) || '.' || ((n / 4) / 256 % 256) || '.' || ((n / 4) % 256))::inet]
                                    ELSE '{}'::inet[] END,
                               md5(a.id::text)
                          FROM (SELECT id, substring(identifier from 6)::int AS n FROM assets
                                 WHERE identifier = ANY (ARRAY(SELECT 'perf:' || g FROM generate_series(?, ? - 1) g))) a
                        """, start, end);
            });
        }
        long seeded = System.nanoTime();

        AssetLinkingService.Summary first = runner.runScoped(tenant, () -> linking.reconcile("benchmark"));
        long firstDone = System.nanoTime();
        AssetLinkingService.Summary steady = runner.runScoped(tenant, () -> linking.reconcile("benchmark"));
        long steadyDone = System.nanoTime();

        LOG.info("asset_linking_benchmark hosts={} seed_ms={} first_ms={} steady_ms={} canonical_assets={} linked_groups={} open_reviews={}",
                hosts, (seeded - seedStart) / 1_000_000, (firstDone - seeded) / 1_000_000, (steadyDone - firstDone) / 1_000_000,
                first.canonicalAssets(), first.linkedGroups(), first.reviewsOpen());

        assertThat(first.sourceAssets()).isEqualTo(hosts);
        // Serial (H3) links ServiceNow and SCCM; the shared hostname and MAC (H5) bring in Intune and BigFix.
        assertThat(first.canonicalAssets()).isEqualTo(hosts / 4);
        assertThat(steady.created()).isZero();
        assertThat(steady.moved()).isZero();
        assertThat(steady.canonicalAssets()).isEqualTo(first.canonicalAssets());
    }
}
