package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.migration.PackagedMigrationCatalog;
import com.prototype.vulnwatch.migration.TenantSearchPathFlywayCallback;
import com.prototype.vulnwatch.migration.TenantSchemaFingerprint;
import com.prototype.vulnwatch.repo.TenantRepository;
import com.zaxxer.hikari.HikariDataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class TenantSchemaMigrationService {

    private static final String LOCK_NAME = "scout-tenant-schema-migrator";
    private static final Duration LOCK_TIMEOUT = Duration.ofSeconds(30);
    private final HikariDataSource dataSource;
    private final JdbcTemplate jdbc;
    private final TenantRepository tenantRepository;
    private final TenantSchemaService schemaService;
    private final TenantSchemaStatusService statusService;
    private final int tenantTarget;

    public TenantSchemaMigrationService(
            @Qualifier("hikariDataSource") HikariDataSource dataSource,
            @Qualifier("platformJdbcTemplate") JdbcTemplate jdbc,
            TenantRepository tenantRepository,
            TenantSchemaService schemaService,
            TenantSchemaStatusService statusService,
            PackagedMigrationCatalog migrationCatalog
    ) {
        this.dataSource = dataSource;
        this.jdbc = jdbc;
        this.tenantRepository = tenantRepository;
        this.schemaService = schemaService;
        this.statusService = statusService;
        this.tenantTarget = migrationCatalog.tenantTarget();
    }

    public MigrationReport migrateAll(boolean reportOnly) {
        UUID runId = UUID.randomUUID();
        Instant startedAt = Instant.now();
        List<SchemaResult> results = new ArrayList<>();
        try (Connection lockConnection = dataSource.getConnection()) {
            acquireLock(lockConnection);
            try {
            List<Tenant> tenants = tenantRepository.findAllByOrderByCreatedAtAsc();
            Tenant templateTenant = tenants.stream()
                    .filter(t -> schemaService.defaultSchemaName().equals(t.getSchemaName()))
                    .findFirst()
                    .orElseThrow(() -> new IllegalStateException("Default tenant registration is required before migration"));

            String templateFingerprint = structuralFingerprint(schemaService.defaultSchemaName());
            for (Tenant tenant : tenants) {
                if (tenant.getId().equals(templateTenant.getId())) {
                    continue;
                }
                results.add(reconcileAndBaseline(tenant, templateFingerprint, reportOnly, runId));
                if (!reportOnly && results.get(results.size() - 1).failed()) {
                    return report(runId, startedAt, results, false, "reconciliation_failed");
                }
            }
            if (reportOnly) {
                results.add(new SchemaResult(templateTenant.getId(), templateTenant.getSchemaName(),
                        "REPORT_ONLY", 1, templateFingerprint, null));
                boolean clean = results.stream().noneMatch(SchemaResult::failed);
                return report(runId, startedAt, results, clean, clean ? null : "structural_drift");
            }

            SchemaResult templateResult = migrateOne(templateTenant, runId);
            results.add(templateResult);
            if (templateResult.failed()) {
                return report(runId, startedAt, results, false, "template_failed");
            }

            List<Tenant> remaining = tenants.stream()
                    .filter(t -> !t.getId().equals(templateTenant.getId()))
                    .toList();
            if (!remaining.isEmpty()) {
                SchemaResult canary = migrateOne(remaining.get(0), runId);
                results.add(canary);
                if (canary.failed()) {
                    return report(runId, startedAt, results, false, "canary_failed");
                }
            }
            for (int offset = 1; offset < remaining.size(); offset += 10) {
                List<Tenant> batch = remaining.subList(offset, Math.min(offset + 10, remaining.size()));
                for (Tenant tenant : batch) {
                    SchemaResult result = migrateOne(tenant, runId);
                    results.add(result);
                    if (result.failed()) {
                        return report(runId, startedAt, results, false, "batch_failed");
                    }
                }
            }
            return report(runId, startedAt, results, true, null);
            } finally {
                releaseLock(lockConnection);
            }
        } catch (SQLException ex) {
            throw new IllegalStateException("Unable to hold the tenant migrator advisory lock", ex);
        }
    }

    public void provisionNewTenant(Tenant tenant) {
        UUID runId = UUID.randomUUID();
        try {
            // Provisioning can be interrupted after the schema clone commits but
            // before Flyway and the tenant status complete. Reconcile the existing
            // schema so retrying the operation is safe.
            schemaService.provisionEmptySchema(tenant.getSchemaName());
            SchemaResult result = migrateOne(tenant, runId);
            if (result.failed()) {
                throw new IllegalStateException(result.failureMessage());
            }
            tenant.setStatus("ACTIVE");
            tenant.setUpdatedAt(Instant.now());
            tenantRepository.save(tenant);
        } catch (RuntimeException ex) {
            statusService.markFailure(tenant.getId(), tenant.getSchemaName(), "PROVISIONING_FAILED",
                    "PROVISIONING_FAILED", ex.getMessage(), runId);
            tenant.setStatus("PROVISIONING_FAILED");
            tenant.setUpdatedAt(Instant.now());
            tenantRepository.save(tenant);
            throw ex;
        }
    }

    private SchemaResult reconcileAndBaseline(
            Tenant tenant,
            String templateFingerprint,
            boolean reportOnly,
            UUID runId
    ) {
        String schema = schemaService.schemaNameForTenant(tenant);
        try {
            schemaService.assertSchemaReady(schema);
            String before = structuralFingerprint(schema);
            if (reportOnly) {
                String status = before.equals(templateFingerprint) ? "BASELINEABLE" : "DRIFTED";
                return new SchemaResult(tenant.getId(), schema, status, 1, before,
                        before.equals(templateFingerprint) ? null : "Structural drift requires reconciliation");
            }
            schemaService.reconcileSafeDifferences(schema);
            String after = structuralFingerprint(schema);
            if (!after.equals(templateFingerprint)) {
                statusService.markFailure(tenant.getId(), schema, "DRIFTED", "STRUCTURAL_DRIFT",
                        "Schema does not match the normalized tenant baseline template", runId);
                return new SchemaResult(tenant.getId(), schema, "DRIFTED", 0, after,
                        "Schema does not match the normalized tenant baseline template");
            }
            return new SchemaResult(tenant.getId(), schema, "BASELINEABLE", 1, after, null);
        } catch (RuntimeException ex) {
            if (!reportOnly) {
                statusService.markFailure(tenant.getId(), schema, "DRIFTED", "RECONCILIATION_FAILED",
                        ex.getMessage(), runId);
            }
            return new SchemaResult(tenant.getId(), schema, "DRIFTED", 0, null, ex.getMessage());
        }
    }

    private SchemaResult migrateOne(Tenant tenant, UUID runId) {
        String schema = schemaService.schemaNameForTenant(tenant);
        statusService.markMigrating(tenant.getId(), schema, runId);
        try {
            Map<String, String> placeholders = new LinkedHashMap<>();
            placeholders.put("tenantId", tenant.getId().toString());
            placeholders.put("tenantSchema", schema);
            Flyway flyway = Flyway.configure()
                    .dataSource(dataSource)
                    .schemas(schema)
                    .defaultSchema(schema)
                    .table("tenant_schema_history")
                    .locations("classpath:db/migration/tenant")
                    .placeholders(placeholders)
                    .callbacks(new TenantSearchPathFlywayCallback(schema))
                    .validateOnMigrate(true)
                    .outOfOrder(false)
                    .initSql("SET search_path TO " + quotedIdentifier(schema)
                            + ", public; SET statement_timeout = '5min'")
                    .load();
            flyway.migrate();
            int version = Integer.parseInt(flyway.info().current().getVersion().getVersion());
            if (version != tenantTarget) {
                throw new IllegalStateException("Tenant migration finished at V" + version
                        + " but packaged target is V" + tenantTarget);
            }
            // Optional package-intelligence module is installed by the schema owner,
            // never by API requests. Fresh tenants receive the same module definitions.
            try (Connection moduleConnection = dataSource.getConnection()) {
                moduleConnection.setAutoCommit(false);
                try (var statement = moduleConnection.createStatement();
                     var resultSet = statement.executeQuery("select to_regclass('platform.package_intelligence_settings') is not null")) {
                    resultSet.next();
                    if (resultSet.getBoolean(1)) {
                        com.prototype.vulnwatch.packageintel.PackageIntelligenceSchema.installTenant(moduleConnection, schema);
                    }
                }
                moduleConnection.commit();
            } catch (SQLException failure) {
                throw new IllegalStateException("Package-intelligence schema provisioning failed", failure);
            }
            String checksum = structuralFingerprint(schema);
            statusService.markCurrent(tenant.getId(), schema, version, checksum, runId);
            return new SchemaResult(tenant.getId(), schema, "CURRENT", version, checksum, null);
        } catch (RuntimeException ex) {
            statusService.markFailure(tenant.getId(), schema, "FAILED", "MIGRATION_FAILED", ex.getMessage(), runId);
            return new SchemaResult(tenant.getId(), schema, "FAILED", 0, null, ex.getMessage());
        }
    }

    public String structuralFingerprint(String schemaName) {
        return jdbc.execute((org.springframework.jdbc.core.ConnectionCallback<String>)
                connection -> TenantSchemaFingerprint.of(connection, schemaName));
    }

    private void acquireLock(Connection connection) throws SQLException {
        Instant deadline = Instant.now().plus(LOCK_TIMEOUT);
        while (Instant.now().isBefore(deadline)) {
            try (PreparedStatement statement = connection.prepareStatement(
                    "select pg_try_advisory_lock(hashtext(?))")) {
                statement.setString(1, LOCK_NAME);
                try (ResultSet result = statement.executeQuery()) {
                    if (result.next() && result.getBoolean(1)) {
                        return;
                    }
                }
            }
            try {
                Thread.sleep(250);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while waiting for tenant migrator lock", ex);
            }
        }
        throw new IllegalStateException("Timed out after 30 seconds waiting for tenant migrator lock");
    }

    private void releaseLock(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "select pg_advisory_unlock(hashtext(?))")) {
            statement.setString(1, LOCK_NAME);
            statement.execute();
        }
    }

    private static String quotedIdentifier(String identifier) {
        return "\"" + identifier.replace("\"", "\"\"") + "\"";
    }

    private MigrationReport report(UUID runId, Instant startedAt, List<SchemaResult> results,
                                   boolean success, String failureCode) {
        return new MigrationReport(runId, startedAt, Instant.now(), success, failureCode, List.copyOf(results));
    }

    public record MigrationReport(UUID runId, Instant startedAt, Instant completedAt, boolean success,
                                  String failureCode, List<SchemaResult> schemas) {
    }

    public record SchemaResult(UUID tenantId, String schemaName, String status, int version,
                               String checksum, String failureMessage) {
        public boolean failed() {
            return "FAILED".equals(status) || "DRIFTED".equals(status);
        }
    }
}
