package com.prototype.vulnwatch.aisecurity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.policy.AiGridPredicateEngine;
import com.prototype.vulnwatch.aisecurity.service.AiGridCatalogSync.CatalogEntry;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/** Loading the packaged policy catalog into a migrated database. */
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class AiGridCatalogSyncPostgresIntegrationTest {
    private static final String STATE = "select md5(string_agg(to_jsonb(v)::text,',' order by policy_id,version))"
            + " from platform.ai_grid_policy_versions v";
    /** Everything the evaluator and the pages read, without the row's own dates and lifecycle. */
    private static final String CONTENT = "select policy_id||'@'||version||' '||(to_jsonb(v)-'lifecycle'-'published_at'-'created_at'"
            + "-'catalog_status'-'authored_by'-'certification_parameter_profile_json'-'package_source_ref'"
            // Text the migrations wrote beside the package; a new version brings its own release notes.
            // Three early versions also name optional capabilities in the package that a migration cleared.
            + "-'release_notes'-'applicability_notes'-'conditional_capabilities_json')::text"
            + " from platform.ai_grid_policy_versions v order by policy_id,version";
    private JdbcTemplate jdbc;
    private AiGridCatalogSync sync;

    @BeforeEach
    void migrate() {
        LocalPostgresTestDatabase.DatabaseConfig database = LocalPostgresTestDatabase.provision("ai_grid_catalog_sync");
        DriverManagerDataSource source = new DriverManagerDataSource(database.url(), database.username(), database.password());
        Flyway flyway = Flyway.configure().configuration(java.util.Map.of("flyway.postgresql.transactional.lock", "false"))
                .dataSource(source).defaultSchema("public").cleanDisabled(false).schemas("public", "platform", "tenant_default")
                .locations("filesystem:src/main/resources/db/migration/postgres_reset").load();
        flyway.clean();
        flyway.migrate();
        jdbc = new JdbcTemplate(source);
        sync = new AiGridCatalogSync(new NamedParameterJdbcTemplate(source), new ObjectMapper(), new AiGridPredicateEngine(),
                new DataSourceTransactionManager(source), mock(BackgroundTaskExecutionPolicy.class), false);
    }

    @Test
    void draftsRunOnlyWhereTheyAreAllowedAndARepeatChangesNothing() {
        List<CatalogEntry> catalog = sync.bundled();
        int migrated = Integer.parseInt(value("select count(*) from platform.ai_grid_policy_versions"));
        AiGridCatalogSync.Result drafts = sync.sync(catalog, true);
        assertEquals(catalog.size() - migrated, drafts.inserted(), "Only versions added after the migrations are new");
        assertEquals(catalog.stream().map(CatalogEntry::policyId).distinct().count(), drafts.live());
        assertEquals("2.1.0", liveVersion("AGCF-MCP-002"), "The newest draft runs");
        assertEquals("SUPERSEDED", lifecycle("AGCF-MCP-002", "1.0.0"));
        String state = value(STATE);
        assertEquals(0, sync.sync(catalog, true).lifecycleChanges());
        assertEquals(state, value(STATE));

        // Nothing is released yet, so an environment that does not run drafts has no live policy.
        assertEquals(0, sync.sync(catalog, false).live());
        assertNull(liveVersion("AGCF-MCP-002"));
    }

    @Test
    void aFreshCatalogHoldsTheSameContentAsTheMigratedOne() {
        List<String> migrated = jdbc.queryForList(CONTENT, String.class);
        jdbc.update("delete from platform.ai_grid_policy_distribution");
        jdbc.update("delete from platform.ai_grid_policy_versions");
        List<CatalogEntry> catalog = sync.bundled();
        assertEquals(catalog.size(), sync.sync(catalog, true).inserted());
        // Versions added after the migrations are in the catalog only.
        List<String> changed = new java.util.ArrayList<>(migrated);
        changed.removeAll(jdbc.queryForList(CONTENT, String.class));
        assertEquals(List.of(), changed, "Every migrated version loads with the same content");
        assertEquals("0", value("select count(*) from platform.ai_grid_policy_distribution where paused"));
    }

    @Test
    void releasingAVersionMakesItLiveAndRetiringTheNewestRetiresThePolicy() {
        CatalogEntry first = entry("AGCF-AGT-001", "1.0.0");
        CatalogEntry second = entry("AGCF-AGT-001", "2.0.0");
        sync.sync(List.of(status(first, "RELEASED"), second), false);
        assertEquals("1.0.0", liveVersion("AGCF-AGT-001"));
        assertEquals("DRAFT", lifecycle("AGCF-AGT-001", "2.0.0"));
        sync.sync(List.of(status(first, "RELEASED"), status(second, "RELEASED")), false);
        assertEquals("2.0.0", liveVersion("AGCF-AGT-001"));
        assertEquals("SUPERSEDED", lifecycle("AGCF-AGT-001", "1.0.0"));
        sync.sync(List.of(status(first, "RELEASED"), status(second, "RETIRED")), true);
        assertNull(liveVersion("AGCF-AGT-001"));
        assertEquals("RETIRED", lifecycle("AGCF-AGT-001", "2.0.0"));
    }

    @Test
    void aChangedPackageOrAnUnknownFactRefusesTheWholeCatalog() {
        String state = value(STATE);
        CatalogEntry good = entry("AGCF-AGT-001", "2.0.0");
        CatalogEntry changed = new CatalogEntry("AGCF-AGT-002", "1.0.0", "0".repeat(64), "RELEASED", "HIGH", "X", null, good.content());
        assertTrue(assertThrows(IllegalStateException.class, () -> sync.sync(List.of(status(good, "RELEASED"), changed), true))
                .getMessage().contains("AGCF-AGT-002 1.0.0"));
        var content = (com.fasterxml.jackson.databind.node.ObjectNode) good.content().deepCopy();
        content.putArray("requiredFacts").addObject().put("factKey", "no.such_fact");
        CatalogEntry unknown = new CatalogEntry("AGCF-AGT-099", "1.0.0", "1".repeat(64), "RELEASED", "HIGH", "X", "Adds a check", content);
        assertThrows(IllegalStateException.class, () -> sync.sync(List.of(status(good, "RELEASED"), unknown), true));
        assertEquals(state, value(STATE), "Nothing is stored from a refused catalog");

        // With known facts the same new version is stored, with its release notes.
        CatalogEntry accepted = new CatalogEntry("AGCF-AGT-099", "1.0.0", "1".repeat(64), "RELEASED", "HIGH", "X", "Adds a check", good.content());
        assertEquals(1, sync.sync(List.of(entry("AGCF-AGT-001", "1.0.0"), status(good, "RELEASED"), accepted), true).inserted());
        assertEquals("Adds a check", value("select release_notes from platform.ai_grid_policy_versions where policy_id='AGCF-AGT-099'"));
    }

    @Test
    void twoWorkersStartingTogetherAgree() throws Exception {
        jdbc.update("delete from platform.ai_grid_policy_distribution");
        jdbc.update("delete from platform.ai_grid_policy_versions");
        List<CatalogEntry> catalog = sync.bundled();
        var pool = Executors.newFixedThreadPool(2);
        try {
            Callable<AiGridCatalogSync.Result> start = () -> sync.sync(catalog, true);
            int inserted = 0;
            for (var result : pool.invokeAll(List.of(start, start))) inserted += result.get().inserted();
            assertEquals(catalog.size(), inserted, "Each version is stored once");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void aPlatformPauseSurvivesTheNextStart() {
        sync.sync(sync.bundled(), true);
        jdbc.update("update platform.ai_grid_policy_distribution set paused=true where policy_id='AGCF-AGT-001'");
        sync.sync(sync.bundled(), true);
        assertEquals("true", value("select paused::text from platform.ai_grid_policy_distribution where policy_id='AGCF-AGT-001'"));
        assertFalse(jdbc.queryForList("select policy_id from " + AiGridPolicyResolution.live() + " p", String.class).contains("AGCF-AGT-001"));
    }

    private CatalogEntry entry(String policy, String version) {
        return new ArrayList<>(sync.bundled()).stream()
                .filter(entry -> entry.policyId().equals(policy) && entry.version().equals(version)).findFirst().orElseThrow();
    }

    private static CatalogEntry status(CatalogEntry entry, String status) {
        return new CatalogEntry(entry.policyId(), entry.version(), entry.digest(), status, entry.severity(), entry.reasonCode(), entry.releaseNotes(), entry.content());
    }

    private String liveVersion(String policy) {
        return jdbc.queryForList("select version from platform.ai_grid_policy_versions where policy_id=? and lifecycle='PUBLISHED'",
                String.class, policy).stream().findFirst().orElse(null);
    }

    private String lifecycle(String policy, String version) {
        return jdbc.queryForObject("select lifecycle from platform.ai_grid_policy_versions where policy_id=? and version=?",
                String.class, policy, version);
    }

    private String value(String sql) { return jdbc.queryForObject(sql, String.class); }
}
