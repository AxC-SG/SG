package com.prototype.vulnwatch.support;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

/**
 * Creates the databases of the PostgreSQL integration tests and drops them again.
 *
 * <p>A database is dropped once its test class has finished and nothing is connected to it, which for a Spring test is
 * when its context leaves the context cache ({@link LocalPostgresTestDatabaseCleanup}). Whatever is left is dropped when
 * the JVM exits. The server may also hold databases that people use, so cleanup never searches it by name pattern: it
 * drops only databases this JVM created, by exact name, and only while the name still belongs to the database it created.
 * {@code -Dpostgres.test.keep-databases=true} turns cleanup off. CI sets it, because its server is discarded after the job
 * and each drop forces a checkpoint that slows the classes running beside it. A JVM that is killed leaves its databases behind; the next run of the same classes replaces them.
 */
public final class LocalPostgresTestDatabase {

    public record DatabaseConfig(String url, String username, String password) {
    }

    private static final String DEFAULT_ADMIN_URL = "jdbc:postgresql://localhost:5432/postgres";
    private static final String NAME_PREFIX = "vulnwatch_it_";
    private static final boolean KEEP_DATABASES = Boolean.getBoolean("postgres.test.keep-databases");
    private static final long EXIT_WAIT_NANOS = Duration.ofSeconds(5).toNanos();
    private static final Map<String, DatabaseConfig> DATABASES = new ConcurrentHashMap<>();
    /** Databases this JVM created and still has to drop. */
    private static final Map<String, CreatedDatabase> CREATED = new ConcurrentHashMap<>();

    private record CreatedDatabase(String key, String name, long oid, String adminUrl, String username, String password) {
        Connection connect() throws SQLException {
            return DriverManager.getConnection(adminUrl, username, password);
        }
    }

    private static volatile boolean exiting;

    static {
        if (!KEEP_DATABASES) {
            Runtime.getRuntime().addShutdownHook(
                    new Thread(LocalPostgresTestDatabase::dropAllAtExit, "drop-test-databases"));
        }
    }

    private LocalPostgresTestDatabase() {
    }

    public static DatabaseConfig provision(String key) {
        return DATABASES.computeIfAbsent(key, LocalPostgresTestDatabase::createDatabase);
    }

    /** Like {@link #provision}, but the database outlives the JVM, for a run that a later run resumes. */
    public static DatabaseConfig provisionAndKeep(String key) {
        DatabaseConfig database = provision(key);
        CREATED.remove(key);
        return database;
    }

    /**
     * Drops the created databases that have no client connected. Call it only when no test class is running, because a
     * running class can be between two connections.
     */
    static void dropUnused() {
        if (!KEEP_DATABASES) {
            dropUnused(key -> true);
        }
    }

    /** Drops the unused databases among the matching keys, also when cleanup is off. */
    static void dropUnused(Predicate<String> keys) {
        CREATED.values().stream().filter(database -> keys.test(database.key()))
                .forEach(database -> dropQuietly(database, false));
    }

    private static void dropAllAtExit() {
        // After an interrupt the test thread can go on to the next class while the JVM is still closing.
        synchronized (CREATED) {
            exiting = true;
        }
        // Spring closes the cached contexts in its own shutdown hook at the same time, so give their pools a moment.
        long deadline = System.nanoTime() + EXIT_WAIT_NANOS;
        dropUnused();
        while (!CREATED.isEmpty() && System.nanoTime() < deadline) {
            try {
                Thread.sleep(200);
            } catch (InterruptedException interrupted) {
                break;
            }
            dropUnused();
        }
        CREATED.values().forEach(database -> dropQuietly(database, true));
    }

    /** Cleanup never fails a test: a database that cannot be dropped is reported and tried again later. */
    private static void dropQuietly(CreatedDatabase database, boolean force) {
        try (Connection connection = database.connect()) {
            if (!stillOurs(connection, database)) {
                forget(database);
            } else if (force || !hasClients(connection, database)) {
                try (Statement statement = connection.createStatement()) {
                    statement.execute("DROP DATABASE IF EXISTS " + database.name() + (force ? " WITH (FORCE)" : ""));
                }
                forget(database);
            }
        } catch (SQLException exception) {
            System.err.println("Could not drop test database " + database.name() + ": " + exception.getMessage());
        }
    }

    /** False when the database is gone or another run has replaced it with its own under the same name. */
    private static boolean stillOurs(Connection connection, CreatedDatabase database) throws SQLException {
        return database.name().startsWith(NAME_PREFIX) && database.oid() == oidOf(connection, database.name());
    }

    private static boolean hasClients(Connection connection, CreatedDatabase database) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datid = ? AND backend_type = 'client backend')")) {
            statement.setLong(1, database.oid());
            try (ResultSet result = statement.executeQuery()) {
                return result.next() && result.getBoolean(1);
            }
        }
    }

    /** The oid of the database with this name, or -1 when there is none. */
    private static long oidOf(Connection connection, String databaseName) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT oid FROM pg_database WHERE datname = ?")) {
            statement.setString(1, databaseName);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getLong(1) : -1;
            }
        }
    }

    private static void forget(CreatedDatabase database) {
        DATABASES.remove(database.key());
        CREATED.remove(database.key());
    }

    private static DatabaseConfig createDatabase(String key) {
        String adminUrl = systemPropertyOrDefault("postgres.test.admin-url", DEFAULT_ADMIN_URL);
        String username = systemPropertyOrDefault("postgres.test.username", System.getProperty("user.name"));
        String password = systemPropertyOrDefault("postgres.test.password", "");
        String databaseName = databaseName(key);

        try (Connection connection = DriverManager.getConnection(adminUrl, username, password);
             Statement statement = connection.createStatement()) {
            synchronized (CREATED) {
                if (exiting) {
                    throw new IllegalStateException("The JVM is exiting; not creating test database " + databaseName);
                }
                statement.execute("DROP DATABASE IF EXISTS " + databaseName + " WITH (FORCE)");
                statement.execute("CREATE DATABASE " + databaseName);
                CREATED.put(key, new CreatedDatabase(
                        key, databaseName, oidOf(connection, databaseName), adminUrl, username, password));
            }
        } catch (SQLException exception) {
            throw new IllegalStateException("Failed to provision local Postgres test database " + databaseName, exception);
        }

        String databaseUrl = adminUrl.replaceFirst("/postgres$", "/" + databaseName);
        return new DatabaseConfig(databaseUrl, username, password);
    }

    /** Database name for a key; the optional {@code postgres.test.db-prefix} keeps parallel lanes apart. */
    public static String databaseName(String key) {
        String prefix = System.getProperty("postgres.test.db-prefix", "");
        return NAME_PREFIX + (prefix.isBlank() ? "" : sanitizeKey(prefix)) + sanitizeKey(key);
    }

    private static String systemPropertyOrDefault(String name, String defaultValue) {
        String value = System.getProperty(name);
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        return value;
    }

    private static String sanitizeKey(String key) {
        String normalized = key == null ? "default" : key.toLowerCase(Locale.ROOT);
        return normalized.replaceAll("[^a-z0-9]+", "_");
    }
}
