package com.prototype.vulnwatch.support;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class LocalPostgresTestDatabasePostgresIntegrationTest {

    /** Databases a test leaves on purpose; each is one this class created, listed by exact name. */
    private final List<String> leftOnPurpose = new ArrayList<>();

    private final LocalPostgresTestDatabase.DatabaseConfig admin = adminDatabase();

    @AfterEach
    void removeWhatTheTestLeft() throws SQLException {
        for (String name : leftOnPurpose) {
            admin("DROP DATABASE IF EXISTS " + name);
        }
    }

    @Test
    void dropsAnUnusedDatabaseAndCreatesItAgainOnRequest() throws SQLException {
        LocalPostgresTestDatabase.provision("cleanup_unused");

        LocalPostgresTestDatabase.dropUnused();
        assertThat(exists("vulnwatch_it_cleanup_unused")).isFalse();

        LocalPostgresTestDatabase.provision("cleanup_unused");
        assertThat(exists("vulnwatch_it_cleanup_unused")).isTrue();
    }

    @Test
    void keepsADatabaseUntilItsLastConnectionCloses() throws SQLException {
        var database = LocalPostgresTestDatabase.provision("cleanup_connected");

        try (Connection open = connect(database)) {
            LocalPostgresTestDatabase.dropUnused();
            assertThat(open.isValid(5)).isTrue();
        }
        awaitNoClients("vulnwatch_it_cleanup_connected");
        LocalPostgresTestDatabase.dropUnused();

        assertThat(exists("vulnwatch_it_cleanup_connected")).isFalse();
    }

    @Test
    void neverDropsADatabaseItDidNotCreate() throws SQLException {
        createOutsideTheHelper("vulnwatch_it_cleanup_foreign");
        LocalPostgresTestDatabase.provision("cleanup_replaced");
        admin("DROP DATABASE vulnwatch_it_cleanup_replaced");
        createOutsideTheHelper("vulnwatch_it_cleanup_replaced");

        LocalPostgresTestDatabase.dropUnused();

        assertThat(exists("vulnwatch_it_cleanup_foreign")).isTrue();
        assertThat(exists("vulnwatch_it_cleanup_replaced")).isTrue();
    }

    @Test
    void keepsADatabaseThatALaterRunResumes() throws SQLException {
        LocalPostgresTestDatabase.provisionAndKeep("cleanup_kept");
        leftOnPurpose.add("vulnwatch_it_cleanup_kept");

        LocalPostgresTestDatabase.dropUnused();

        assertThat(exists("vulnwatch_it_cleanup_kept")).isTrue();
    }

    private void createOutsideTheHelper(String name) throws SQLException {
        admin("DROP DATABASE IF EXISTS " + name);
        admin("CREATE DATABASE " + name);
        leftOnPurpose.add(name);
    }

    private boolean exists(String name) throws SQLException {
        return count("SELECT count(*) FROM pg_database WHERE datname = '" + name + "'") == 1;
    }

    /** The server ends a session shortly after the client closes it. */
    private void awaitNoClients(String name) throws SQLException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (count("SELECT count(*) FROM pg_stat_activity WHERE datname = '" + name + "'") > 0
                && System.nanoTime() < deadline) {
            Thread.onSpinWait();
        }
    }

    private long count(String sql) throws SQLException {
        try (Connection connection = connect(admin); Statement statement = connection.createStatement();
                var result = statement.executeQuery(sql)) {
            result.next();
            return result.getLong(1);
        }
    }

    private void admin(String sql) throws SQLException {
        try (Connection connection = connect(admin); Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private static Connection connect(LocalPostgresTestDatabase.DatabaseConfig database) throws SQLException {
        return DriverManager.getConnection(database.url(), database.username(), database.password());
    }

    private static LocalPostgresTestDatabase.DatabaseConfig adminDatabase() {
        return new LocalPostgresTestDatabase.DatabaseConfig(
                property("postgres.test.admin-url", "jdbc:postgresql://localhost:5432/postgres"),
                property("postgres.test.username", System.getProperty("user.name")),
                property("postgres.test.password", ""));
    }

    private static String property(String name, String defaultValue) {
        String value = System.getProperty(name);
        return value == null || value.isBlank() ? defaultValue : value;
    }
}
