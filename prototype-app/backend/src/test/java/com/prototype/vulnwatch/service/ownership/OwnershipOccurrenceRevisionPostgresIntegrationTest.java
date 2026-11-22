package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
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

/**
 * Tenant V81: with incremental inventory correlation off (the V77 default), linking or unlinking a software occurrence
 * to its ownership subject must not bump {@code platform.tenant_intelligence_processing.required_revision}, while a
 * real inventory change on the same row still does.
 */
@PostgresIntegrationTest
class OwnershipOccurrenceRevisionPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ownership_occurrence_revision");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipSubjectService subjects;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;

    @BeforeEach
    void setUp() {
        String slug = "occ-rev-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void ownershipOnlyUpdatesLeaveTheRevisionAloneButInventoryChangesStillBumpIt() {
        assertThat(jdbc.queryForObject("SELECT count(*) FROM inventory_correlation_settings", Integer.class))
                .as("incremental correlation is off by default").isZero();
        UUID asset = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type)"
                + " VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')", asset, "host-" + asset, "host-" + asset);
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, original_filename, status, uploaded_at)"
                + " VALUES (?, ?, 'HOST_INVENTORY', 'inventory.json', 'SUCCESS', now())", upload, asset);
        UUID component = UUID.randomUUID();
        jdbc.update("INSERT INTO inventory_components (id, component_status, ecosystem, package_name, purl, version, asset_id,"
                + " sbom_upload_id, ingested_at, last_observed_at)"
                + " VALUES (?, 'ACTIVE', 'maven', 'fixture', 'pkg:maven/test/fixture@1', '1', ?, ?, now(), now())",
                component, asset, upload);
        inventory.subjectForAsset(asset).orElseThrow();
        long beforeLink = requiredRevision();

        // The real registration path sets ownership_subject_id on the occurrence.
        assertThat(subjects.registerOccurrences(100)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT ownership_subject_id FROM inventory_components WHERE id = ?", UUID.class, component))
                .isNotNull();
        assertThat(requiredRevision()).as("linking is not an inventory change").isEqualTo(beforeLink);

        // The statement retireOccurrences issues to clear the link.
        jdbc.update("UPDATE inventory_components SET ownership_subject_id = NULL WHERE id = ?", component);
        assertThat(requiredRevision()).as("unlinking is not an inventory change").isEqualTo(beforeLink);

        // A real inventory change still schedules re-evaluation.
        jdbc.update("UPDATE inventory_components SET version = '2' WHERE id = ?", component);
        assertThat(requiredRevision()).isEqualTo(beforeLink + 1);

        // An update that changes the subject together with an inventory column is not ownership-only.
        UUID subject = jdbc.queryForObject("SELECT ownership_subject_id FROM assets WHERE id = ?", UUID.class, asset);
        jdbc.update("UPDATE inventory_components SET ownership_subject_id = ?, version = '3' WHERE id = ?", subject, component);
        assertThat(requiredRevision()).isEqualTo(beforeLink + 2);
    }

    private long requiredRevision() {
        return TenantContext.runAsPlatform(() -> jdbc.queryForObject(
                "SELECT required_revision FROM platform.tenant_intelligence_processing WHERE tenant_id = ?", Long.class, tenant.getId()));
    }
}
