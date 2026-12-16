package com.prototype.vulnwatch.migration;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.IngestionJobWorkerService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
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

/** Tenant V102 closes the AI posture findings of the rules platform V41 and V42 deleted, and nothing else. */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class RetiredAiGridRuleFindingsMigrationPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("retired_ai_grid_rule_findings");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private IngestionJobWorkerService ingestionJobWorkerService;
    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;
    @Autowired private TenantService tenants;

    @Test
    void closesFindingsOfDeletedRulesWithAReasonAndLeavesEveryOtherFindingAlone() {
        Tenant tenant = tenants.createTenant("Retired Rules Co", "retired-rules-co", "pilot", null);
        DriverManagerDataSource source = new DriverManagerDataSource(DATABASE.url(), DATABASE.username(), DATABASE.password());
        JdbcTemplate jdbc = new JdbcTemplate(source);
        migrate(tenant, source, "101");
        String schema = '"' + tenant.getSchemaName() + '"';

        UUID deletedByV42 = finding(jdbc, schema, tenant, "AI_POSTURE", "AGCF-AWS-005", "OPEN");
        UUID deletedByV41 = finding(jdbc, schema, tenant, "AI_POSTURE", "AWS_BEDROCK_WEAK_GUARDRAIL", "SUPPRESSED");
        UUID kept = finding(jdbc, schema, tenant, "AI_POSTURE", "AGCF-AGT-001", "OPEN");
        UUID baseline = finding(jdbc, schema, tenant, "AI_POSTURE", "AI_GUARDRAIL_CONFIGURATION_CHANGED_AFTER_APPROVAL", "OPEN");
        UUID exposure = finding(jdbc, schema, tenant, "AI_EXPOSURE", "R2_SENSITIVE_RETRIEVAL_CONTROL_GAP", "OPEN");
        UUID alreadyResolved = finding(jdbc, schema, tenant, "AI_POSTURE", "AGCF-AWS-006", "RESOLVED");
        jdbc.update("update " + schema + ".findings set suppressed_until=now() + interval '30 days', suppression_reason='Waiting on vendor'"
                + " where id=?", deletedByV41);
        jdbc.update("insert into " + schema + ".finding_list_projection (finding_id, status, patch_available, risk_score, updated_at,"
                + " created_at, finding_kind) values (?, 'OPEN', false, 7, now(), now(), 'AI_POSTURE')", deletedByV42);
        UUID request = UUID.randomUUID();
        jdbc.update("insert into " + schema + ".finding_suppression_requests (id, finding_id, finding_kind, requested_by, decision_due_at,"
                + " reason, proposed_suppressed_until) values (?, ?, 'AI_POSTURE', 'analyst', now() + interval '1 day',"
                + " 'Vendor fix pending', now() + interval '30 days')", request, deletedByV41);

        migrate(tenant, source, "102");

        for (UUID closed : new UUID[] {deletedByV42, deletedByV41}) {
            assertEquals("AUTO_CLOSED|NOT_AFFECTED|AUTO_POLICY_PLATFORM_DEPRECATED|system", jdbc.queryForObject(
                    "select concat_ws('|', status, decision_state, closed_reason, closed_by) from " + schema + ".findings where id=?",
                    String.class, closed));
            assertEquals(1, jdbc.queryForObject("select count(*) from " + schema + ".finding_events where finding_id=?"
                    + " and event_type='AUTO_CLOSED' and details_json->>'closedReason'='AUTO_POLICY_PLATFORM_DEPRECATED'",
                    Integer.class, closed));
        }
        assertEquals("OPEN", jdbc.queryForObject("select details_json->>'fromStatus' from " + schema + ".finding_events where finding_id=?",
                String.class, deletedByV42));
        assertEquals(null, jdbc.queryForObject("select suppressed_until from " + schema + ".findings where id=?",
                java.sql.Timestamp.class, deletedByV41), "Suppression is cleared, as an automatic close clears it");
        assertEquals("CANCELLED", jdbc.queryForObject("select status from " + schema + ".finding_suppression_requests where id=?",
                String.class, request));
        assertEquals("AUTO_CLOSED", jdbc.queryForObject("select status from " + schema + ".finding_list_projection where finding_id=?",
                String.class, deletedByV42));
        // A kept rule, a digest-baseline finding and an exposure (which names a correlation, not a rule) stay open;
        // closed history does not change.
        for (Map.Entry<UUID, String> unchanged : Map.of(kept, "OPEN", baseline, "OPEN", exposure, "OPEN",
                alreadyResolved, "RESOLVED").entrySet()) {
            assertEquals(unchanged.getValue(), jdbc.queryForObject("select status from " + schema + ".findings where id=?",
                    String.class, unchanged.getKey()));
            assertEquals(0, jdbc.queryForObject("select count(*) from " + schema + ".finding_events where finding_id=?",
                    Integer.class, unchanged.getKey()));
        }
    }

    private static UUID finding(JdbcTemplate jdbc, String schema, Tenant tenant, String kind, String policyId, String status) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                insert into %s.findings (id, display_id, tenant_id, finding_kind, fingerprint, workflow_class, policy_id,
                    policy_version, status, decision_state, creation_source, matched_by, confidence_score, risk_score,
                    severity_override, first_observed_at, last_observed_at, created_at, updated_at)
                values (?, ?, ?, ?, ?, ?, ?, '1.0.0', ?, 'AFFECTED', 'AI_SECURITY', 'ai-grid-policy', 1, 7, 'HIGH',
                    now(), now(), now(), now())
                """.formatted(schema), id, "R-" + id.toString().substring(0, 8), tenant.getId(), kind, "retired-" + id,
                "AI_EXPOSURE".equals(kind) ? "VALIDATED_EXPOSURE" : "POSTURE_FINDING", policyId, status);
        return id;
    }

    private static void migrate(Tenant tenant, javax.sql.DataSource source, String target) {
        Flyway.configure().dataSource(source).schemas(tenant.getSchemaName()).defaultSchema(tenant.getSchemaName())
                .table("tenant_schema_history").locations("classpath:db/migration/tenant")
                .placeholders(Map.of("tenantId", tenant.getId().toString(), "tenantSchema", tenant.getSchemaName()))
                .callbacks(new TenantSearchPathFlywayCallback(tenant.getSchemaName()))
                .initSql("SET search_path TO " + tenant.getSchemaName() + ", public").target(target).load().migrate();
    }
}
