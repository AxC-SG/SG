package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Tenant V95: with incremental inventory correlation off (the default), inventory changes bump
 * {@code platform.tenant_intelligence_processing.required_revision} once per transaction instead of once per row, so a
 * bulk import no longer updates the same platform row once for every component. Every committed inventory change still
 * raises the revision, and a bump undone by a savepoint rollback does not suppress the next one.
 */
@PostgresIntegrationTest
class InventoryRevisionOncePerTransactionPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("inventory_revision_once");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private PlatformTransactionManager transactions;

    private Tenant tenant;
    private UUID asset;
    private UUID upload;

    @BeforeEach
    void setUp() {
        String slug = "inv-rev-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        asset = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type)"
                + " VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')", asset, "host-" + asset, "host-" + asset);
        upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, original_filename, status, uploaded_at)"
                + " VALUES (?, ?, 'HOST_INVENTORY', 'inventory.json', 'SUCCESS', now())", upload, asset);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM inventory_correlation_settings", Integer.class))
                .as("incremental correlation is off by default").isZero();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void aBulkImportRaisesTheRevisionOncePerTransaction() {
        long before = requiredRevision();

        insertComponents("bulk-", 1_000);
        assertThat(requiredRevision()).as("one statement of 1,000 rows").isEqualTo(before + 1);

        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            insertComponents("tx-", 500);
            jdbc.update("UPDATE inventory_components SET version = '2' WHERE package_name = 'bulk-1'");
            jdbc.update("DELETE FROM inventory_components WHERE package_name = 'bulk-2'");
        });
        assertThat(requiredRevision()).as("insert, update and delete in one transaction").isEqualTo(before + 2);

        jdbc.update("UPDATE inventory_components SET version = '3' WHERE package_name = 'bulk-3'");
        jdbc.update("UPDATE inventory_components SET version = '4' WHERE package_name = 'bulk-3'");
        assertThat(requiredRevision()).as("each committed transaction still raises it").isEqualTo(before + 4);
    }

    @Test
    void aBumpUndoneByASavepointRollbackDoesNotSuppressTheNextChange() {
        insertComponents("bulk-", 10);
        long before = requiredRevision();

        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            // Plain SQL savepoints: the application's JPA transaction manager does not offer nested transactions.
            jdbc.execute("SAVEPOINT before_bump");
            jdbc.update("UPDATE inventory_components SET version = '5' WHERE package_name = 'bulk-1'");
            jdbc.execute("ROLLBACK TO SAVEPOINT before_bump");
            assertThat(requiredRevision()).as("the bump went with the savepoint").isEqualTo(before);
            jdbc.update("UPDATE inventory_components SET version = '6' WHERE package_name = 'bulk-2'");
        });

        assertThat(requiredRevision()).isEqualTo(before + 1);
    }

    @Test
    void aRolledBackTransactionLeavesTheRevisionAlone() {
        insertComponents("bulk-", 10);
        long before = requiredRevision();

        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            insertComponents("rolled-back-", 10);
            status.setRollbackOnly();
        });

        assertThat(requiredRevision()).isEqualTo(before);
    }

    private void insertComponents(String prefix, int count) {
        jdbc.update("""
                INSERT INTO inventory_components (id, component_status, ecosystem, package_name, purl, version, asset_id,
                    sbom_upload_id, ingested_at, last_observed_at)
                SELECT gen_random_uuid(), 'ACTIVE', 'npm', ? || g, 'pkg:npm/' || ? || g || '@1', '1', ?, ?, now(), now()
                  FROM generate_series(1, ?) g""", prefix, prefix, asset, upload, count);
    }

    private long requiredRevision() {
        Long revision = TenantContext.runAsPlatform(() -> jdbc.queryForObject(
                "SELECT coalesce(max(required_revision), 0) FROM platform.tenant_intelligence_processing WHERE tenant_id = ?",
                Long.class, tenant.getId()));
        return revision == null ? 0 : revision;
    }
}
