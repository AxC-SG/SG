package com.prototype.vulnwatch.migration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Real-PostgreSQL proof for the CBOM tenant migrations: every new tenant table is forced behind
 * row-level security and isolates tenants for a non-superuser, V15 upgrades a populated V14 schema
 * in place, and V121 removes pinning without losing a tenant's thresholds, switches or history.
 */
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class CbomTenantMigrationIsolationPostgresIntegrationTest {

    private static final String TENANT_A = "e5fe0d29-1d64-4175-8ce6-c34f42b214cc";
    private static final String TENANT_B = "00000000-0000-4000-8000-000000001515";
    private static final String RLS_ROLE = "cbom_migration_rls_role";
    private static final String[] TABLES = {"finding_suppression_requests", "cbom_tenant_settings", "cbom_rule_configurations",
            "cbom_assessment_runs", "cbom_validation_issues", "cbom_claim_assurances", "cbom_relationships",
            "cbom_rule_availability", "cbom_rule_selection_history", "cbom_posture_snapshots", "cbom_report_artifacts", "campaign_findings", "finding_ticket_attempts", "cbom_contradictions", "cbom_gate_policies", "cbom_gate_tokens"};
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("cbom_migration_isolation");

    @Test
    void cbomMigrationsForceRlsUpgradeInPlace() throws Exception {
        platform("58").migrate();
        theFirstShippedProfilesAndLibraryCatalogEqualTheRowsTheyReplace();
        platform("latest").migrate();
        registerTenant(TENANT_B, "tenant_b");
        tenant("tenant_default", TENANT_A, "14").migrate();

        // A V14 tenant already holding a rule configuration upgrades to V15 without losing it.
        execute("insert into tenant_default.cbom_rule_configurations (tenant_id, version_policy, pinned_version)"
                + " values ('" + TENANT_A + "', 'PINNED', '1.0.0')");
        tenant("tenant_default", TENANT_A, "19").migrate();
        assertEquals("19", tenant("tenant_default", TENANT_A, "19").info().current().getVersion().getVersion());
        assertEquals("CURRENT", queryText("select pin_state from tenant_default.cbom_rule_configurations"));
        assertEquals("1.0.0", queryText("select pinned_version from tenant_default.cbom_rule_configurations"));
        assertNull(queryText("select effective_version from tenant_default.cbom_rule_configurations"));
        assertThrows(SQLException.class, () -> execute(
                "update tenant_default.cbom_rule_configurations set pin_state = 'BOGUS'"));
        assertTrue(queryBoolean("select count(*) = 1 from information_schema.columns where table_schema = 'tenant_default'"
                + " and table_name = 'findings' and column_name = 'verification_status'"), "V13 verification columns");

        prepareNonSuperuserRole();
        for (String table : TABLES) {
            assertTrue(queryBoolean("select c.relrowsecurity and c.relforcerowsecurity from pg_class c"
                    + " join pg_namespace n on n.oid = c.relnamespace"
                    + " where n.nspname = 'tenant_default' and c.relname = '" + table + "'"), table + " must FORCE RLS");
            assertEquals(1, queryInt("select count(*) from pg_policies where schemaname = 'tenant_default'"
                    + " and tablename = '" + table + "' and policyname = 'tenant_isolation'"), table);
        }

        insertSettings(TENANT_B, TENANT_B);
        insertHistory(TENANT_A, TENANT_A);
        insertHistory(TENANT_B, TENANT_B);
        insertAvailability(TENANT_B, TENANT_B);

        assertEquals(1, queryIntAsTenant(TENANT_A, "select count(*) from tenant_default.cbom_rule_configurations"));
        assertEquals(0, queryIntAsTenant(TENANT_B, "select count(*) from tenant_default.cbom_rule_configurations"));
        assertEquals(0, queryIntAsTenant(TENANT_A, "select count(*) from tenant_default.cbom_tenant_settings"));
        assertEquals(1, queryIntAsTenant(TENANT_B, "select count(*) from tenant_default.cbom_tenant_settings"));
        assertEquals(1, queryIntAsTenant(TENANT_A, "select count(*) from tenant_default.cbom_rule_selection_history"));
        assertEquals(0, queryIntAsTenant(TENANT_A, "select count(*) from tenant_default.cbom_rule_availability"));
        assertEquals(1, queryIntAsTenant(TENANT_B, "select count(*) from tenant_default.cbom_rule_availability"));
        assertEquals(0, queryIntAsTenant(null, "select count(*) from tenant_default.cbom_rule_selection_history"));

        // WITH CHECK stops a tenant from writing rows attributed to another tenant.
        for (var attempt : new ThrowingRunnable[] {() -> insertSettings(TENANT_A, TENANT_B),
                () -> insertHistory(TENANT_A, TENANT_B), () -> insertAvailability(TENANT_A, TENANT_B)}) {
            SQLException spoof = assertThrows(SQLException.class, attempt::run);
            assertTrue(spoof.getMessage().toLowerCase().contains("row-level security"), spoof.getMessage());
        }

        // V110: package 1.0.0 is no longer shipped, so its pin returns to FOLLOW_LATEST with no disabled rules.
        tenant("tenant_default", TENANT_A, "110").migrate();
        assertEquals("FOLLOW_LATEST", queryText("select version_policy from tenant_default.cbom_rule_configurations"));
        assertNull(queryText("select pinned_version from tenant_default.cbom_rule_configurations"));
        assertEquals("{}", queryText("select disabled_rule_ids::text from tenant_default.cbom_rule_configurations"));
        assertFalse(queryBoolean("select count(*) = 1 from information_schema.columns where table_schema = 'tenant_default'"
                + " and table_name = 'cbom_components' and column_name = 'signature_algorithm'"), "V110 drops signature_algorithm");
        assertTrue(queryBoolean("select count(*) = 2 from pg_constraint c join pg_class t on t.oid = c.conrelid"
                + " join pg_namespace n on n.oid = t.relnamespace where n.nspname = 'tenant_default'"
                + " and t.relname = 'cbom_components' and c.contype = 'c'"
                + " and (pg_get_constraintdef(c.oid) like '%quantum_class%' or pg_get_constraintdef(c.oid) like '%crypto_function_class%')"),
                "V110 checks the quantum and function classes");

        // V121: thresholds, switches and history survive; pinning and package availability are gone.
        execute("update tenant_default.cbom_rule_configurations set version_policy = 'PINNED', pinned_version = '2.0.0',"
                + " parameters_json = '{\"minimumRsaBits\": 3072}', disabled_rule_ids = '{CBOM-MISSING-USAGE}'");
        tenant("tenant_default", TENANT_A, "121").migrate();
        assertEquals("3072|{CBOM-MISSING-USAGE}", queryText("select parameters_json->>'minimumRsaBits' || '|' || disabled_rule_ids::text"
                + " from tenant_default.cbom_rule_configurations"));
        assertEquals(1, queryIntAsTenant(TENANT_A, "select count(*) from tenant_default.cbom_rule_selection_history"));
        assertEquals(0, queryInt("select count(*) from information_schema.columns where table_schema = 'tenant_default'"
                + " and table_name = 'cbom_rule_configurations' and column_name in ('version_policy', 'pinned_version', 'pin_state')"));
        assertNull(queryText("select to_regclass('tenant_default.cbom_rule_availability')::text"));
        assertNull(queryText("select to_regclass('platform.cbom_rule_rollout_leases')::text"));
        assertTrue(queryBoolean("select c.relrowsecurity and c.relforcerowsecurity from pg_class c join pg_namespace n on n.oid = c.relnamespace"
                + " where n.nspname = 'tenant_default' and c.relname = 'cbom_policy_state'"), "cbom_policy_state must FORCE RLS");
        assertEquals(1, queryInt("select count(*) from pg_policies where schemaname = 'tenant_default'"
                + " and tablename = 'cbom_policy_state' and policyname = 'tenant_isolation'"));
    }

    @FunctionalInterface
    private interface ThrowingRunnable { void run() throws SQLException; }

    private void insertSettings(String sessionTenant, String rowTenant) throws SQLException {
        asTenant(sessionTenant, "insert into tenant_default.cbom_tenant_settings (tenant_id) values (?::uuid)", rowTenant);
    }

    private void insertHistory(String sessionTenant, String rowTenant) throws SQLException {
        asTenant(sessionTenant, "insert into tenant_default.cbom_rule_selection_history"
                + " (id, tenant_id, package_id, action, version_policy, actor, reason)"
                + " values (gen_random_uuid(), ?::uuid, 'scoutgrid-baseline', 'TENANT_UPDATE', 'FOLLOW_LATEST', 'admin', 'test')", rowTenant);
    }

    private void insertAvailability(String sessionTenant, String rowTenant) throws SQLException {
        asTenant(sessionTenant, "insert into tenant_default.cbom_rule_availability"
                + " (tenant_id, package_id, package_version, package_digest, evaluator_major, rollout_stage, status)"
                + " values (?::uuid, 'scoutgrid-baseline', '1.0.0', 'sha256:x', 1, 'GENERAL', 'EFFECTIVE')", rowTenant);
    }

    private void asTenant(String sessionTenant, String sql, String rowTenant) throws SQLException {
        try (Connection connection = connection()) {
            enterTenantContext(connection, sessionTenant);
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setString(1, rowTenant);
                statement.executeUpdate();
            }
        }
    }

    /** V59 drops these tables; the files that replace them must not change a tenant's result. */
    private void theFirstShippedProfilesAndLibraryCatalogEqualTheRowsTheyReplace() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode libraries = mapper.readTree(java.nio.file.Path.of("src/main/resources/cbom-policy/library-catalog/1.json").toFile()).path("libraries");
        Map<String, JsonNode> shipped = new java.util.TreeMap<>();
        for (JsonNode library : libraries) shipped.put(library.path("libraryKey").asText(), library);
        assertEquals(libraries.size(), shipped.size());
        Map<String, JsonNode> stored = new java.util.TreeMap<>();
        for (String row : queryTexts("""
                select jsonb_build_object('libraryKey', library_key, 'displayName', display_name, 'purlType', purl_type, 'purlName', purl_name,
                    'cpeVendor', cpe_vendor, 'cpeProduct', cpe_product, 'versionScheme', version_scheme, 'mlKemMinVersion', ml_kem_min_version,
                    'mlDsaMinVersion', ml_dsa_min_version, 'slhDsaMinVersion', slh_dsa_min_version, 'hybridTlsMinVersion', hybrid_tls_min_version,
                    'pqcSupported', pqc_supported, 'sourceUrl', source_url, 'reviewedAt', reviewed_at, 'catalogVersion', catalog_version,
                    'note', note, 'assessmentScope', assessment_scope, 'capabilities', jsonb_build_object(
                        'keyEstablishment', key_establishment_support, 'signature', signature_support, 'parameterSets', parameter_sets,
                        'condition', build_condition, 'conditionStatus', build_condition_status, 'conditionEvidence', build_condition_evidence))::text
                  from platform.crypto_library_catalog
                """)) {
            JsonNode library = mapper.readTree(row);
            stored.put(library.path("libraryKey").asText(), library);
        }
        assertEquals(stored, shipped);

        List<String> profiles = queryTexts("""
                select jsonb_build_object('profileId', profile_id, 'version', profile_version, 'name', name, 'citationUrl', citation_url,
                    'description', description, 'deadlines', deadlines, 'minimumClassicalBits', minimum_classical_bits,
                    'hndlSecrecyYears', hndl_secrecy_years, 'custom', custom)::text
                  from platform.pqc_policy_profiles
                """);
        assertEquals(3, profiles.size());
        for (String row : profiles) {
            JsonNode profile = mapper.readTree(row);
            assertEquals(profile, mapper.readTree(java.nio.file.Path.of("src/main/resources/cbom-policy/pqc-profiles",
                    profile.path("profileId").asText().toLowerCase(java.util.Locale.ROOT), "1.json").toFile()));
        }
    }

    private List<String> queryTexts(String sql) throws SQLException {
        try (Connection connection = connection(); Statement statement = connection.createStatement(); ResultSet rows = statement.executeQuery(sql)) {
            List<String> values = new java.util.ArrayList<>();
            while (rows.next()) values.add(rows.getString(1));
            return values;
        }
    }

    private Flyway platform(String target) {
        return Flyway.configure().configuration(java.util.Map.of("flyway.postgresql.transactional.lock", "false")).dataSource(DATABASE.url(), DATABASE.username(), DATABASE.password())
                .defaultSchema("public").locations("filesystem:src/main/resources/db/migration/postgres_reset").target(target)
                .validateOnMigrate(true).load();
    }

    private Flyway tenant(String schema, String tenantId, String target) {
        return Flyway.configure().dataSource(DATABASE.url(), DATABASE.username(), DATABASE.password())
                .schemas(schema).defaultSchema(schema).table("tenant_schema_history")
                .locations("filesystem:src/main/resources/db/migration/tenant")
                .placeholders(Map.of("tenantSchema", schema, "tenantId", tenantId))
                .target(target).validateOnMigrate(true).load();
    }

    private Connection connection() throws SQLException {
        return DriverManager.getConnection(DATABASE.url(), DATABASE.username(), DATABASE.password());
    }

    private void prepareNonSuperuserRole() throws SQLException {
        try (Connection connection = connection(); Statement statement = connection.createStatement()) {
            statement.execute("do $$ begin"
                    + " if not exists (select 1 from pg_roles where rolname = '" + RLS_ROLE + "') then"
                    + "   create role " + RLS_ROLE + " nosuperuser nobypassrls;"
                    + " end if;"
                    + " end $$");
            statement.execute("grant usage on schema platform, tenant_default to " + RLS_ROLE);
            statement.execute("grant select, references on all tables in schema platform to " + RLS_ROLE);
            statement.execute("grant select, insert, update, delete on all tables in schema tenant_default to " + RLS_ROLE);
        }
    }

    private void enterTenantContext(Connection connection, String tenantId) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute("set role " + RLS_ROLE);
        }
        try (PreparedStatement statement = connection.prepareStatement("select set_config('app.current_tenant_id', ?, false)")) {
            statement.setString(1, tenantId == null ? "" : tenantId);
            statement.execute();
        }
    }

    private void registerTenant(String id, String schema) throws SQLException {
        try (Connection connection = connection(); PreparedStatement statement = connection.prepareStatement(
                "insert into platform.tenants ("
                        + " id,created_at,max_connector_count,max_daily_exposure_refreshes,max_daily_sbom_uploads,"
                        + " max_export_rows,max_service_account_count,name,plan_code,schema_name,slug,status,updated_at)"
                        + " values (?::uuid,now(),10,10,10,10000,10,'Isolation tenant','pilot',?,?,'ACTIVE',now())")) {
            statement.setString(1, id);
            statement.setString(2, schema);
            statement.setString(3, schema.replace('_', '-'));
            statement.executeUpdate();
        }
    }

    private void execute(String sql) throws SQLException {
        try (Connection connection = connection(); Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private int queryInt(String sql) throws SQLException {
        try (Connection connection = connection(); Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            resultSet.next();
            return resultSet.getInt(1);
        }
    }

    private boolean queryBoolean(String sql) throws SQLException {
        try (Connection connection = connection(); Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            resultSet.next();
            return resultSet.getBoolean(1);
        }
    }

    private String queryText(String sql) throws SQLException {
        try (Connection connection = connection(); Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            resultSet.next();
            return resultSet.getString(1);
        }
    }

    private int queryIntAsTenant(String tenantId, String sql) throws SQLException {
        try (Connection connection = connection()) {
            enterTenantContext(connection, tenantId);
            try (Statement statement = connection.createStatement(); ResultSet resultSet = statement.executeQuery(sql)) {
                resultSet.next();
                return resultSet.getInt(1);
            }
        }
    }
}
