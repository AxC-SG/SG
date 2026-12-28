package com.prototype.vulnwatch.migration;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.IngestionJobWorkerService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.List;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** Tenant V118 keeps only what a tenant admin turned off; every platform default and preview becomes "on". */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class AiPolicySwitchMigrationPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_policy_switch_migration");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private IngestionJobWorkerService ingestionJobWorkerService;
    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;
    @Autowired private TenantService tenants;

    @Test
    void onlyATenantsOwnOffChoiceSurvives() {
        Tenant tenant = tenants.createTenant("Policy Switch Migration Co", "policy-switch-migration-co", "pilot", null);
        DriverManagerDataSource source = new DriverManagerDataSource(DATABASE.url(), DATABASE.username(), DATABASE.password());
        JdbcTemplate jdbc = new JdbcTemplate(source);
        String table = '"' + tenant.getSchemaName() + "\".ai_grid_policy_selections";
        migrate(tenant, source, "117");
        jdbc.update("delete from " + table);
        for (String[] row : List.of(new String[] {"OFF-BY-ADMIN", "DISABLED", "TENANT_OVERRIDE"},
                new String[] {"OFF-BY-DEFAULT", "DISABLED", "PLATFORM_DEFAULT"},
                new String[] {"PREVIEW", "PREVIEW", "TENANT_OVERRIDE"},
                new String[] {"REQUIRED", "REQUIRED", "PLATFORM_DEFAULT"},
                new String[] {"ON", "ENABLED", "TENANT_OVERRIDE"})) {
            jdbc.update("insert into " + table + " (policy_id, tenant_id, selection, configuration_source, updated_by,"
                    + " platform_policy_version) values (?, ?, ?, ?, 'operator', '1.0.0')", row[0], tenant.getId(), row[1], row[2]);
        }

        migrate(tenant, source, "118");

        assertEquals(List.of("OFF-BY-ADMIN:DISABLED", "OFF-BY-DEFAULT:ENABLED", "ON:ENABLED", "PREVIEW:ENABLED", "REQUIRED:ENABLED"),
                jdbc.queryForList("select policy_id||':'||selection from " + table + " where platform_policy_version is null"
                        + " order by policy_id", String.class));
    }

    private static void migrate(Tenant tenant, javax.sql.DataSource source, String target) {
        Flyway.configure().dataSource(source).schemas(tenant.getSchemaName()).defaultSchema(tenant.getSchemaName())
                .table("tenant_schema_history").locations("classpath:db/migration/tenant")
                .placeholders(Map.of("tenantId", tenant.getId().toString(), "tenantSchema", tenant.getSchemaName()))
                .callbacks(new TenantSearchPathFlywayCallback(tenant.getSchemaName()))
                .initSql("SET search_path TO " + tenant.getSchemaName() + ", public").target(target).load().migrate();
    }
}
