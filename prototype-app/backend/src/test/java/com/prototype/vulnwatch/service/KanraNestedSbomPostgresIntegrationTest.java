package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.support.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import static org.junit.jupiter.api.Assertions.*;

@PostgresIntegrationTest
class KanraNestedSbomPostgresIntegrationTest {
    static final LocalPostgresTestDatabase.DatabaseConfig DB = LocalPostgresTestDatabase.provision("kanra_nested_sbom");
    @DynamicPropertySource static void db(DynamicPropertyRegistry r) { PostgresITSupport.registerDatabaseProperties(r, DB); }
    @Autowired TenantService tenants;
    @Autowired TenantWorkRunner work;
    @Autowired BomApplicationService applications;
    @Autowired BomIngestionOrchestrator ingestion;
    @Autowired BomInventoryReadService read;
    @Autowired JdbcTemplate jdbc;

    /** lib-a, lib-b, lib-c and minimatch, once each in standing inventory. */
    static final int DISTINCT_PACKAGES = 4;
    /** lib-a and minimatch each appear twice in the tree. */
    static final int OCCURRENCES = 6;

    @Test void importsEveryOccurrenceAndDeduplicatesStandingInventory() throws Exception {
        // The committed fixture nests components two levels deep and repeats packages across branches. A real application
        // SBOM can be checked instead with -Dkanra.sbom.path=<file> -Dkanra.sbom.inventory=<n> -Dkanra.sbom.occurrences=<n>.
        String path = System.getProperty("kanra.sbom.path");
        byte[] content = path == null
                ? new org.springframework.core.io.ClassPathResource("fixtures/sbom/nested-components.cdx.json").getContentAsByteArray()
                : java.nio.file.Files.readAllBytes(java.nio.file.Path.of(path));
        int inventory = path == null ? DISTINCT_PACKAGES : Integer.getInteger("kanra.sbom.inventory");
        int occurrences = path == null ? OCCURRENCES : Integer.getInteger("kanra.sbom.occurrences");
        var tenant = tenants.getDefaultTenant();
        var binding = applications.bind(tenant, new BomApplicationService.Selection(null, UUID.randomUUID(),
                "Kanra nested regression", BomType.SBOM, "test", "offline-sbom"));
        work.runScopedChecked(tenant, () -> ingestion.ingestFromUpload(tenant, BomType.SBOM, AssetType.APPLICATION,
                binding.assetName(), binding.assetIdentifier(), "fixture", content, path == null ? "nested-components.cdx.json" : "kanra-mobile-sbom.json",
                new com.prototype.vulnwatch.dto.BomSourceSelector(binding.sourceId(), null, BomSourceCompleteness.PARTIAL, Set.of(), "test")));
        work.runScoped(tenant, () -> {
            assertEquals(inventory, jdbc.queryForObject("select count(*) from inventory_components where tenant_id=? and asset_id=? and component_status='ACTIVE'", Integer.class, tenant.getId(), binding.applicationId()));
            assertEquals(occurrences, jdbc.queryForObject("select count(*) from bom_components c join bom_ingestion_records b on b.id=c.bom_id where b.tenant_id=? and b.asset_id=? and c.is_active", Integer.class, tenant.getId(), binding.applicationId()));
            var nested = jdbc.queryForList("select c.id from bom_components c join bom_ingestion_records b on b.id=c.bom_id where b.tenant_id=? and b.asset_id=? and c.name='minimatch' and c.version='10.2.4' and c.is_active", UUID.class, tenant.getId(), binding.applicationId());
            assertFalse(nested.isEmpty());
            nested.forEach(id -> assertEquals(id.toString(), read.getComponentDetail(tenant,id).componentId()));
        });
    }
}
