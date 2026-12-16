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
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * Tenant V103 removes the selections, parameters, scopes, overrides and assessments of the rules platform V41 and V42
 * deleted, keeps an assessment a finding points to, and leaves live rules alone.
 */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class DeletedAiGridRuleRowsMigrationPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("deleted_ai_grid_rule_rows");
    private static final List<String> DELETED = List.of("AGCF-AWS-005", "AWS_BEDROCK_WEAK_GUARDRAIL");
    private static final String LIVE = "AGCF-AGT-001";
    private static final List<String> TABLES = List.of("ai_grid_policy_selections", "ai_grid_policy_parameters",
            "ai_grid_policy_scopes", "ai_grid_policy_artifact_overrides", "ai_grid_assessments");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private IngestionJobWorkerService ingestionJobWorkerService;
    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;
    @Autowired private TenantService tenants;

    @Test
    void removesRowsOfDeletedRulesAndKeepsLiveRulesAndFindingEvidence() {
        Tenant tenant = tenants.createTenant("Deleted Rule Rows Co", "deleted-rule-rows-co", "pilot", null);
        DriverManagerDataSource source = new DriverManagerDataSource(DATABASE.url(), DATABASE.username(), DATABASE.password());
        JdbcTemplate jdbc = new JdbcTemplate(source);
        migrate(tenant, source, "108");
        String schema = '"' + tenant.getSchemaName() + '"';
        UUID artifact = UUID.randomUUID();
        jdbc.update("insert into " + schema + ".ai_security_artifacts (id, tenant_id, provider, provider_resource_id, artifact_type,"
                + " native_kind, name, account_id, region, attributes_json, first_observed_at, last_observed_at)"
                + " values (?, ?, 'AWS', 'arn:aws:bedrock:agent/one', 'AI_AGENT', 'AWS_BEDROCK_AGENT', 'one', '123456789012',"
                + " 'us-east-1', '{}'::jsonb, now(), now())", artifact, tenant.getId());
        for (String rule : List.of(DELETED.get(0), DELETED.get(1), LIVE)) {
            jdbc.update("delete from " + schema + ".ai_grid_policy_selections where policy_id=?", rule);
            jdbc.update("insert into " + schema + ".ai_grid_policy_selections (policy_id, tenant_id, selection, updated_by,"
                    + " configuration_source) values (?, ?, 'ENABLED', 'operator', 'TENANT_OVERRIDE')", rule, tenant.getId());
            jdbc.update("insert into " + schema + ".ai_grid_policy_parameters (policy_id, tenant_id, parameters_json, updated_by)"
                    + " values (?, ?, '{\"approved\":[\"x\"]}'::jsonb, 'operator')", rule, tenant.getId());
            jdbc.update("insert into " + schema + ".ai_grid_policy_scopes (policy_id, tenant_id, updated_by) values (?, ?, 'operator')",
                    rule, tenant.getId());
            jdbc.update("insert into " + schema + ".ai_grid_policy_artifact_overrides (id, tenant_id, policy_id, artifact_id, override,"
                    + " created_by) values (?, ?, ?, ?, 'EXCLUDE', 'operator')", UUID.randomUUID(), tenant.getId(), rule, artifact);
            assessment(jdbc, schema, tenant, rule, artifact);
        }
        // A closed finding of a deleted rule keeps the assessment it points to.
        UUID evidence = assessment(jdbc, schema, tenant, DELETED.get(0), artifact);
        UUID finding = UUID.randomUUID();
        jdbc.update("insert into " + schema + ".findings (id, display_id, tenant_id, finding_kind, fingerprint, workflow_class, policy_id,"
                + " policy_version, status, decision_state, creation_source, matched_by, confidence_score, risk_score, assessment_id,"
                + " first_observed_at, last_observed_at, created_at, updated_at) values (?, 'R-1', ?, 'AI_POSTURE', 'deleted-rule', "
                + " 'POSTURE_FINDING', ?, '1.0.0', 'AUTO_CLOSED', 'NOT_AFFECTED', 'AI_SECURITY', 'ai-grid-policy', 1, 7, ?,"
                + " now(), now(), now(), now())", finding, tenant.getId(), DELETED.get(0), evidence);

        migrate(tenant, source, "109");

        for (String table : TABLES) {
            int expectedDeleted = "ai_grid_assessments".equals(table) ? 1 : 0;
            assertEquals(expectedDeleted, count(jdbc, schema, table, DELETED), table + " keeps nothing of a deleted rule but finding evidence");
            assertEquals(1, count(jdbc, schema, table, List.of(LIVE)), table + " keeps the live rule");
        }
        assertEquals(1, jdbc.queryForObject("select count(*) from " + schema + ".ai_grid_assessments where id=?", Integer.class, evidence));
        assertEquals("ENABLED|TENANT_OVERRIDE", jdbc.queryForObject("select concat_ws('|', selection, configuration_source) from "
                + schema + ".ai_grid_policy_selections where policy_id=?", String.class, LIVE));
        assertEquals("AUTO_CLOSED", jdbc.queryForObject("select status from " + schema + ".findings where id=?", String.class, finding));
    }

    private static UUID assessment(JdbcTemplate jdbc, String schema, Tenant tenant, String rule, UUID artifact) {
        UUID id = UUID.randomUUID();
        jdbc.update("insert into " + schema + ".ai_grid_assessments (id, tenant_id, run_id, policy_id, policy_version, subject_type,"
                + " subject_id, selection, applicability, evidence_readiness, decision, reason_code, fingerprint, evaluation_as_of)"
                + " values (?, ?, ?, ?, '1.0.0', 'ARTIFACT', ?, 'ENABLED', 'APPLICABLE', 'READY', 'FAIL', 'TEST', ?, now())",
                id, tenant.getId(), UUID.randomUUID(), rule, artifact, id.toString().replace("-", ""));
        return id;
    }

    private static int count(JdbcTemplate jdbc, String schema, String table, List<String> rules) {
        return jdbc.queryForObject("select count(*) from " + schema + "." + table + " where policy_id = any(?)", Integer.class,
                (Object) rules.toArray(String[]::new));
    }

    private static void migrate(Tenant tenant, javax.sql.DataSource source, String target) {
        Flyway.configure().dataSource(source).schemas(tenant.getSchemaName()).defaultSchema(tenant.getSchemaName())
                .table("tenant_schema_history").locations("classpath:db/migration/tenant")
                .placeholders(Map.of("tenantId", tenant.getId().toString(), "tenantSchema", tenant.getSchemaName()))
                .callbacks(new TenantSearchPathFlywayCallback(tenant.getSchemaName()))
                .initSql("SET search_path TO " + tenant.getSchemaName() + ", public").target(target).load().migrate();
    }
}
