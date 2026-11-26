package com.prototype.vulnwatch.aisecurity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.prototype.vulnwatch.aisecurity.service.AiGridApiService;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.ExceptionPolicyConflictException;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@PostgresIntegrationTest
class AiExposureFalsePositivePostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_exposure_false_positive");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenants;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantSchemaExecutionService tenantExecution;
    @Autowired private NamedParameterJdbcTemplate jdbc;
    @Autowired private AiGridApiService api;
    @Autowired private com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService aiFindings;

    @Test
    void exposureFalsePositiveSuppressesFindingAsFalsePositive() {
        Tenant tenant = tenant("fp-ok");
        tenantExecution.run(tenant, () -> {
            UUID finding = seedFinding(tenant);
            UUID exposure = seedExposure(tenant, finding);

            api.dispositionExposure(tenant, exposure, "FALSE_POSITIVE", "analyst@example.test", "Scanner misread");

            Map<String, Object> row = jdbc.queryForMap(
                    "select status,exception_type,suppression_reason,suppressed_until from findings where id=:id",
                    Map.of("id", finding));
            assertEquals("SUPPRESSED", row.get("status"));
            assertEquals("FALSE_POSITIVE", row.get("exception_type"));
            assertEquals("Scanner misread", row.get("suppression_reason"));
            assertNull(row.get("suppressed_until"), "a false positive needs no expiry");
            assertEquals("REJECTED", jdbc.queryForObject(
                    "select disposition from ai_grid_exposure_dispositions where exposure_path_id=:id",
                    Map.of("id", exposure), String.class));
            assertEquals(1, jdbc.queryForObject(
                    "select count(*) from finding_events where finding_id=:id and event_type='SUPPRESSED'"
                            + " and exception_type='FALSE_POSITIVE'", Map.of("id", finding), Integer.class));
            return null;
        });
    }

    @Test
    void theAiFindingResponseCarriesTheExceptionTypeSoTheScreenNeverGuessesIt() {
        Tenant tenant = tenant("fp-response");
        tenantExecution.run(tenant, () -> {
            UUID finding = seedFinding(tenant);
            UUID exposure = seedExposure(tenant, finding);
            jdbc.update("""
                    insert into finding_subjects (id, tenant_id, finding_id, subject_type, subject_id, subject_role)
                    values (:id, :tenantId, :finding, 'EXPOSURE_PATH', :exposure, 'PRIMARY')
                    """, Map.of("id", UUID.randomUUID(), "tenantId", tenant.getId(), "finding", finding, "exposure", exposure));
            assertNull(aiFindings.finding(tenant, finding).exceptionType());

            api.dispositionExposure(tenant, exposure, "FALSE_POSITIVE", "analyst@example.test", "Scanner misread");

            var response = aiFindings.finding(tenant, finding);
            assertEquals("FALSE_POSITIVE", response.exceptionType());
            assertEquals("Scanner misread", response.suppressionReason());
            assertNull(response.suppressedUntil());
            return null;
        });
    }

    @Test
    void exposureFalsePositiveRespectsPolicyRequestRequired() {
        Tenant tenant = tenant("fp-policy");
        tenantExecution.run(tenant, () -> {
            UUID finding = seedFinding(tenant);
            UUID exposure = seedExposure(tenant, finding);
            jdbc.update("""
                    insert into finding_exception_policy (tenant_id, finding_kind, severity, max_days, request_required)
                    values (:tenantId, 'AI_EXPOSURE', 'UNKNOWN', 30, true)
                    """, Map.of("tenantId", tenant.getId()));

            assertThrows(ExceptionPolicyConflictException.class, () ->
                    api.dispositionExposure(tenant, exposure, "FALSE_POSITIVE", "analyst@example.test", "x"));

            assertEquals("OPEN", jdbc.queryForObject("select status from findings where id=:id",
                    Map.of("id", finding), String.class));
            assertEquals(0, jdbc.queryForObject("select count(*) from ai_grid_exposure_dispositions",
                    Map.of(), Integer.class));
            return null;
        });
    }

    private Tenant tenant(String slug) {
        Tenant tenant = tenants.createTenant("AI exposure FP " + UUID.randomUUID(), slug + "-" + UUID.randomUUID(), "pilot", null);
        migrations.provisionNewTenant(tenant);
        return tenant;
    }

    private UUID seedFinding(Tenant tenant) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                insert into findings
                    (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                     risk_score, confidence_score, status, finding_kind, fingerprint, workflow_class, title)
                values (:id, :tenantId, now(), now(), 'AI_SECURITY', :displayId, 'AI_GRID',
                        8.0, 1.0, 'OPEN', 'AI_EXPOSURE', :fingerprint, 'POSTURE_FINDING', 'Exposure finding')
                """, Map.of("id", id, "tenantId", tenant.getId(), "displayId", "EX-" + id.toString().substring(0, 8),
                "fingerprint", String.format("%064x", Math.abs(id.hashCode()))));
        return id;
    }

    private UUID seedExposure(Tenant tenant, UUID finding) {
        UUID artifact = UUID.randomUUID();
        jdbc.update("""
                insert into ai_security_artifacts
                    (id,tenant_id,provider,provider_resource_id,artifact_type,native_kind,name,account_id,region,
                     attributes_json,first_observed_at,last_observed_at)
                values (:id,:tenantId,'AWS',:resourceId,'AI_AGENT','AWS_BEDROCK_AGENT','agent','123456789012',
                        'us-east-1','{}'::jsonb,now(),now())
                """, new MapSqlParameterSource().addValue("id", artifact).addValue("tenantId", tenant.getId())
                .addValue("resourceId", "arn:test:" + artifact));
        UUID id = UUID.randomUUID();
        jdbc.update("""
                insert into ai_grid_exposure_paths
                    (id,tenant_id,fingerprint,correlation_id,correlation_version,root_cause_artifact_id,
                     canonical_path_signature,state,status,severity,title,impact,root_cause,breakpoint,
                     confidence_method,confidence_method_version,confidence,first_observed_at,last_observed_at,
                     last_complete_run_id,finding_id)
                values (:id,:tenantId,:fp,'R2_TEST','1.0.0',:artifact,:fp,'VALIDATED_EXPOSURE','OPEN','HIGH',
                        'Exposure','impact','cause','breakpoint','TEST','1.0.0',0.9,now(),now(),:run,:finding)
                """, new MapSqlParameterSource().addValue("id", id).addValue("tenantId", tenant.getId())
                .addValue("fp", String.format("%064x", Math.abs(id.hashCode()))).addValue("artifact", artifact)
                .addValue("run", UUID.randomUUID()).addValue("finding", finding));
        return id;
    }
}
