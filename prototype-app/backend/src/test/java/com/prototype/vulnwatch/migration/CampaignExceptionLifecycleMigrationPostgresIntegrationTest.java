package com.prototype.vulnwatch.migration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Tenant V86 (Phase 0C §3.5): the guard stops the migration while any campaign exception holds an unknown status, and
 * the same schema migrates once that test data is deleted. The migration itself is never edited.
 */
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class CampaignExceptionLifecycleMigrationPostgresIntegrationTest {

    private static final String TENANT_A = "e5fe0d29-1d64-4175-8ce6-c34f42b214cc";
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("campaign_exception_lifecycle_migration");

    @Test
    void unknownStatusBlocksMigration() throws Exception {
        platform().migrate();
        tenant("85").migrate();
        UUID campaign = UUID.randomUUID();
        update("insert into tenant_default.campaigns (id, tenant_id, name, status, created_by, created_at, updated_at, scope_kind, membership_state)"
                + " values (?, ?::uuid, 'Guard fixture', 'ACTIVE', 'test', now(), now(), 'FINDINGS', 'COMPLETE')", campaign, TENANT_A);
        UUID good = exception(campaign, "APPROVED");
        UUID bad = exception(campaign, "LEGACY_UNKNOWN");

        FlywayException failure = assertThrows(FlywayException.class, () -> tenant("86").migrate());
        assertTrue(rootMessage(failure).contains("unknown status values"), rootMessage(failure));
        assertEquals(0, integer("select count(*) from information_schema.columns where table_schema = 'tenant_default'"
                + " and table_name = 'campaign_exceptions' and column_name = 'expires_at'"), "nothing was applied");

        // The fix is to delete and reseed the test data; the migration is not edited.
        update("delete from tenant_default.campaign_exceptions where id = ?", bad);
        tenant("86").migrate();
        assertEquals(1, integer("select count(*) from tenant_default.campaign_exceptions where id = '" + good + "' and expires_at is null"));
        assertThrows(SQLException.class, () -> exception(campaign, "LEGACY_UNKNOWN"));
        exception(campaign, "EXPIRED");
    }

    private UUID exception(UUID campaign, String status) throws SQLException {
        UUID id = UUID.randomUUID();
        update("insert into tenant_default.campaign_exceptions (id, tenant_id, campaign_id, title, reason, status, requested_by,"
                + " requested_at, created_at, updated_at) values (?, ?::uuid, ?, 'Fixture', 'Fixture', ?, 'test', now(), now(), now())",
                id, TENANT_A, campaign, status);
        return id;
    }

    private static String rootMessage(Throwable failure) {
        StringBuilder all = new StringBuilder();
        for (Throwable t = failure; t != null; t = t.getCause()) all.append(t.getMessage()).append('\n');
        return all.toString();
    }

    private Flyway platform() {
        return Flyway.configure().configuration(Map.of("flyway.postgresql.transactional.lock", "false"))
                .dataSource(DATABASE.url(), DATABASE.username(), DATABASE.password())
                .defaultSchema("public").locations("filesystem:src/main/resources/db/migration/postgres_reset")
                .validateOnMigrate(true).load();
    }

    private Flyway tenant(String target) {
        return Flyway.configure().dataSource(DATABASE.url(), DATABASE.username(), DATABASE.password())
                .schemas("tenant_default").defaultSchema("tenant_default").table("tenant_schema_history")
                .locations("filesystem:src/main/resources/db/migration/tenant")
                .placeholders(Map.of("tenantSchema", "tenant_default", "tenantId", TENANT_A))
                .target(target).validateOnMigrate(true).load();
    }

    private void update(String sql, Object... args) throws SQLException {
        try (Connection connection = connection(); PreparedStatement statement = prepare(connection, sql, args)) {
            statement.executeUpdate();
        }
    }

    private int integer(String sql) throws SQLException {
        try (Connection connection = connection(); PreparedStatement statement = prepare(connection, sql);
             ResultSet resultSet = statement.executeQuery()) {
            resultSet.next();
            return resultSet.getInt(1);
        }
    }

    private Connection connection() throws SQLException {
        return DriverManager.getConnection(DATABASE.url(), DATABASE.username(), DATABASE.password());
    }

    private PreparedStatement prepare(Connection connection, String sql, Object... args) throws SQLException {
        try (java.sql.Statement statement = connection.createStatement()) {
            statement.execute("select set_config('app.current_tenant_id', '" + TENANT_A + "', false)");
        }
        PreparedStatement statement = connection.prepareStatement(sql);
        for (int i = 0; i < args.length; i++) statement.setObject(i + 1, args[i]);
        return statement;
    }
}
