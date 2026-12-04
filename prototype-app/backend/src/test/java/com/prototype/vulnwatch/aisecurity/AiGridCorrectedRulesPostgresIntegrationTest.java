package com.prototype.vulnwatch.aisecurity;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ObservationEnvelopeV1;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiGridAssessmentService;
import com.prototype.vulnwatch.aisecurity.service.AiGridCapabilityService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityObservationService;
import com.prototype.vulnwatch.aisecurity.service.AiSecuritySyncRunFacade;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.IngestionJobWorkerService;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** Runs the live rules that platform V40 corrected. Unread, old or denied data must never pass or fail. */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class AiGridCorrectedRulesPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_grid_corrected_rules");
    private static final String OTHER = "OTHER_AI_ARTIFACT";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private IngestionJobWorkerService ingestionJobWorkerService;
    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;
    @Autowired private TenantService tenants;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantSchemaExecutionService tenantExecution;
    @Autowired private AiSecuritySyncRunFacade runs;
    @Autowired private AiSecurityObservationService observations;
    @Autowired private AiGridCapabilityService capabilities;
    @Autowired private AiGridAssessmentService assessments;
    @Autowired private NamedParameterJdbcTemplate jdbc;

    /** Words are written the way the provider writes them. Unknown is a word the rule must not guess about; null means none. */
    private record Fixture(String rule, String family, String type, String kind, String setting, Object bad, Object good, Object unknown) { }

    @Test
    void everyAwsRuleHandlesFailPassMissingOldAndDenied() {
        Tenant tenant = provision("Corrected Aws Co", "corrected-aws-co");
        String models = "BEDROCK_DEPLOYABLE_MODELS";
        String gateway = "AWS_AGENTCORE_GATEWAYS";
        for (Fixture fixture : List.of(
                new Fixture("AWS-001", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "guardrailAttached", false, true, null),
                new Fixture("AWS-002", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "minimumStrength", "MEDIUM", "HIGH", "EXTREME"),
                new Fixture("AWS-003", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "status", "FAILED", "DELETING", "NEW_STATE"),
                new Fixture("AWS-004", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "executionRoleArn", "", "arn:aws:iam::1:role/r", null),
                new Fixture("AWS-010", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "status", "FAILED", "READY", "NEW_STATE"),
                new Fixture("AWS-011", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "kmsKeyArn", "", "arn:aws:kms:k", null),
                new Fixture("AWS-014", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "contextualGroundingFilterCount", 0, 1, null),
                new Fixture("AWS-015", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "deniedTopicCount", 0, 1, null),
                new Fixture("AWS-018", "BEDROCK_KNOWLEDGE_BASES", "KNOWLEDGE_BASE", "AWS_BEDROCK_KNOWLEDGE_BASE", "status", "UPDATE_UNSUCCESSFUL", "ACTIVE", "NEW_STATE"),
                new Fixture("AWS-019", "BEDROCK_DATA_SOURCES", "DATA_SOURCE", "AWS_BEDROCK_DATA_SOURCE", "status", "FAILED", "AVAILABLE", "NEW_STATE"),
                new Fixture("AWS-020", "BEDROCK_KNOWLEDGE_BASES", "KNOWLEDGE_BASE", "AWS_BEDROCK_KNOWLEDGE_BASE", "dataSourceCount", 0, 1, null),
                new Fixture("AWS-024", "S3_EXPOSURE", "DATA_STORE", "AWS_S3_BUCKET", "effectivePublicAccess", true, false, null),
                new Fixture("AWS-025", models, "AI_MODEL", "AWS_BEDROCK_CUSTOM_MODEL", "modelKmsKeyArn", "", "arn:aws:kms:k", null),
                new Fixture("AWS-026", models, "AI_MODEL", "AWS_BEDROCK_IMPORTED_MODEL", "modelKmsKeyArn", "", "arn:aws:kms:k", null),
                new Fixture("AWS-027", models, "AI_MODEL", "AWS_BEDROCK_MODEL", "modelLifecycleStatus", "LEGACY", "ACTIVE", "NEW_STATE"),
                new Fixture("AWS-028", models, "AI_MODEL", "AWS_BEDROCK_MODEL", "modelIdentifier", "bad.model", "good.model", ""),
                new Fixture("AWS-028", models, "AI_MODEL", "AWS_BEDROCK_MODEL", "providerName", "Other", "Amazon", ""),
                new Fixture("AWS-029", models, "AI_MODEL", "AWS_BEDROCK_CUSTOM_MODEL", "status", "Failed", "Active", "NewState"),
                new Fixture("AWS-029", "BEDROCK_MODEL_CUSTOMIZATION_JOBS", OTHER, "AWS_BEDROCK_MODEL_CUSTOMIZATION_JOB", "status", "Failed", "Stopped", "NewState"),
                new Fixture("AWS-030", models, "AI_MODEL", "AWS_BEDROCK_PROVISIONED_MODEL", "status", "Failed", "InService", "NewState"),
                new Fixture("AWS-031", gateway, "MCP_GATEWAY", "AWS_AGENTCORE_GATEWAY", "inboundAuthType", "NONE", "AWS_IAM", "UNKNOWN"),
                new Fixture("AWS-032", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET", "outboundAuthType", "NONE", "OAUTH", "UNKNOWN"),
                new Fixture("AWS-033", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET", "status", "SYNCHRONIZE_UNSUCCESSFUL", "READY", "NEW_STATE"),
                new Fixture("AWS-036", "SAGEMAKER_ENDPOINTS", OTHER, "AWS_SAGEMAKER_ENDPOINT", "status", "Failed", "InService", "NewState"),
                new Fixture("AWS-036", "SAGEMAKER_MODEL_REGISTRY", "AI_MODEL", "AWS_SAGEMAKER_MODEL_PACKAGE", "status", "Failed", "Completed", "NewState"),
                new Fixture("AWS-036", "SAGEMAKER_SPACES", OTHER, "AWS_SAGEMAKER_SPACE", "status", "Update_Failed", "InService", "NewState"),
                new Fixture("AWS-038", "BEDROCK_FLOWS", OTHER, "AWS_BEDROCK_FLOW", "status", "Failed", "NotPrepared", "NewState"),
                new Fixture("AWS-012", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "contentFilterCount", 0, 1, null),
                new Fixture("AWS-017", "S3_EXPOSURE", "DATA_STORE", "AWS_S3_BUCKET", "effectivePublicAccess", true, false, null)))
            check(tenant, fixture);
    }

    @Test
    void everyAzureRuleHandlesFailPassMissingOldAndDenied() {
        Tenant tenant = provision("Corrected Azure Co", "corrected-azure-co");
        String accounts = "AZURE_AI_ACCOUNTS";
        for (Fixture fixture : List.of(
                new Fixture("AZR-003", accounts, OTHER, accounts, "localAuthEnabled", true, false, null),
                new Fixture("AZR-004", accounts, OTHER, accounts, "customerManagedKey", false, true, null),
                new Fixture("AZR-005", accounts, OTHER, accounts, "diagnosticLoggingEnabled", false, true, null),
                new Fixture("AZR-006", "AZURE_DIAGNOSTIC_SETTINGS", OTHER, "AZURE_DIAGNOSTIC_SETTINGS", "hasDestination", false, true, null),
                new Fixture("AZR-007", accounts, OTHER, accounts, "provisioningState", "Failed", "Succeeded", "NewState"),
                new Fixture("AZR-007", "AZURE_SEARCH_SERVICES", OTHER, "AZURE_SEARCH_SERVICES", "provisioningState", "failed", "succeeded", "newState"),
                new Fixture("AZR-008", accounts, OTHER, accounts, "tags", Map.of("env", "x"), Map.of("Owner", "team"), null),
                new Fixture("AZR-008", "AZURE_SEARCH_SERVICES", OTHER, "AZURE_SEARCH_SERVICES", "tags", Map.of("env", "x"), Map.of("owner", "team"), null),
                new Fixture("AZR-010", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "raiNonBlockingFilterObserved", true, false, null),
                new Fixture("AZR-011", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "raiFilterCount", 0, 2, null),
                new Fixture("AZR-019", "AZURE_FOUNDRY_AGENTS", "MCP_SERVER", "AZURE_FOUNDRY_MCP_SERVER", "foundryAuthAuthoritative", false, true, null)))
            check(tenant, fixture);
    }

    private void check(Tenant tenant, Fixture f) {
        String name = f.rule() + " " + f.kind() + " " + f.setting();
        Map<String, Object> base = switch (f.rule()) {
            case "AWS-028" -> "providerName".equals(f.setting()) ? Map.of("modelIdentifier", "good.model") : Map.of("providerName", "Amazon");
            case "AZR-010" -> Map.of("raiFilterEvidenceComplete", true);
            default -> Map.of();
        };
        select(tenant, f.rule());
        if ("AWS-028".equals(f.rule())) {
            assertEquals("UNKNOWN", run(tenant, f, with(base, f.setting(), f.good()), Instant.now(), ScopeStatus.COMPLETE), name + " no list");
            parameter(tenant, f.rule(), "approvedModels", "[\"good.model\"]");
        }
        assertEquals("FAIL", run(tenant, f, with(base, f.setting(), f.bad()), Instant.now(), ScopeStatus.COMPLETE), name);
        assertEquals("PASS", run(tenant, f, with(base, f.setting(), f.good()), Instant.now(), ScopeStatus.COMPLETE), name);
        assertEquals("UNKNOWN", run(tenant, f, base, Instant.now(), ScopeStatus.COMPLETE), name + " missing");
        if (f.unknown() != null) {
            assertEquals("UNKNOWN", run(tenant, f, with(base, f.setting(), f.unknown()), Instant.now(), ScopeStatus.COMPLETE), name + " unknown word");
        }
        assertEquals("UNKNOWN", run(tenant, f, with(base, f.setting(), f.good()), Instant.now().minusSeconds(172_800), ScopeStatus.COMPLETE), name + " old");
        // Search services keep their last reading for 24 hours, like every rule without its own permission.
        if ("AZURE_SEARCH_SERVICES".equals(f.kind())) return;
        run(tenant, f, with(base, f.setting(), f.good()), Instant.now(), ScopeStatus.COMPLETE);
        assertEquals("UNKNOWN", run(tenant, f, with(base, f.setting(), null), Instant.now(), ScopeStatus.PARTIAL), name + " denied");
        if ("AWS-028".equals(f.rule())) parameter(tenant, f.rule(), "approvedModels", "[]");
    }

    @Test
    void aGuardrailWithNoFiltersIsReportedOnceAndYourMinimumIsUsed() {
        Tenant tenant = provision("Corrected Guardrail Co", "corrected-guardrail-co");
        Fixture weak = new Fixture("AWS-002", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "minimumStrength", null, null, null);
        assertEquals("NOT_APPLICABLE", run(tenant, weak, Map.of("minimumStrength", "NONE", "contentFilterCount", 0), Instant.now(), ScopeStatus.COMPLETE));
        assertEquals("FAIL", latest(tenant, "AWS-012", weak.kind()));
        assertEquals("FAIL", run(tenant, weak, Map.of("minimumStrength", "MEDIUM", "contentFilterCount", 1), Instant.now(), ScopeStatus.COMPLETE));
        parameter(tenant, "AWS-002", "minimumGuardrailStrength", "\"MEDIUM\"");
        assertEquals("PASS", run(tenant, weak, Map.of("minimumStrength", "MEDIUM", "contentFilterCount", 1), Instant.now(), ScopeStatus.COMPLETE));
    }

    @Test
    void oneFaultMakesOneFindingForEachReplacedPair() {
        Tenant tenant = provision("Corrected Pairs Co", "corrected-pairs-co");
        Map<Fixture, Map<String, Object>> faults = Map.of(
                new Fixture("AWS-001", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "", null, null, null), Map.of("guardrailAttached", false),
                new Fixture("AWS-002", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "", null, null, null),
                Map.of("minimumStrength", "LOW", "contentFilterCount", 2),
                new Fixture("AWS-017", "S3_EXPOSURE", "DATA_STORE", "AWS_S3_BUCKET", "", null, null, null), Map.of("effectivePublicAccess", true),
                new Fixture("AZR-003", "AZURE_AI_ACCOUNTS", OTHER, "AZURE_AI_ACCOUNTS", "", null, null, null),
                Map.of("localAuthEnabled", true, "diagnosticLoggingEnabled", true, "tags", Map.of("owner", "t")),
                new Fixture("AZR-010", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "", null, null, null),
                Map.of("raiFilterEvidenceComplete", true, "raiNonBlockingFilterObserved", true, "raiFilterCount", 1));
        faults.forEach((f, settings) -> {
            run(tenant, f, settings, Instant.now(), ScopeStatus.COMPLETE);
            assertEquals(List.of("AGCF-" + f.rule()), open(tenant, f.kind()), f.rule());
        });
        Fixture account = new Fixture("AZR-005", "AZURE_AI_ACCOUNTS", OTHER, "AZURE_AI_ACCOUNTS", "", null, null, null);
        run(tenant, account, Map.of("localAuthEnabled", false, "diagnosticLoggingEnabled", false, "customerManagedKey", true,
                "tags", Map.of("owner", "t")), Instant.now(), ScopeStatus.COMPLETE);
        assertEquals(List.of("AGCF-AZR-005"), open(tenant, account.kind()));
    }

    private List<String> open(Tenant tenant, String kind) {
        return tenantExecution.run(tenant, () -> jdbc.queryForList("""
                select f.policy_id from findings f join finding_subjects s on s.finding_id=f.id
                  join ai_security_artifacts a on a.id=s.subject_id where f.status='OPEN' and a.native_kind=:kind order by 1
                """, Map.of("kind", kind), String.class));
    }

    private String run(Tenant tenant, Fixture f, Map<String, Object> settings, Instant observedAt, ScopeStatus status) {
        boolean aws = f.rule().startsWith("AWS");
        String provider = aws ? "AWS" : "AZURE";
        String account = aws ? "123456789012" : "sub";
        String region = aws ? "us-east-1" : "eastus";
        UUID connector = connector(tenant, provider, account, region);
        UUID run = runs.start(tenant).getId();
        // Some rules also need a second permission, which this scan has.
        Set<String> families = new java.util.TreeSet<>(Set.of(f.family()));
        if (aws) families.addAll(Set.of("BEDROCK_AGENTS", "BEDROCK_INFERENCE_PROFILES"));
        else families.addAll(Set.of("AZURE_AI_ACCOUNTS", "AZURE_DIAGNOSTIC_SETTINGS"));
        capabilities.registerRun(tenant, run, provider, connector, account, List.of(region), List.copyOf(families));
        for (String family : families) {
            boolean subject = family.equals(f.family());
            String scope = provider + ":" + account + ":" + region + ":" + family;
            String pii = "AWS_S3_BUCKET".equals(f.kind()) ? ("AWS-024".equals(f.rule()) ? "SCANNED_PII_FOUND" : "SCANNED_CLEAN") : null;
            observations.ingest(tenant, new ObservationEnvelopeV1(AiSecurityObservationService.CONTRACT_VERSION, run, connector,
                    tenant.getId(), provider, aws ? account : "azure-test-tenant", account, region, family, scope, 0, 1,
                    run + ":" + scope + ":0", family + run, observedAt, subject ? status : ScopeStatus.COMPLETE,
                    !subject ? List.of() : List.of(pii == null
                            ? new ArtifactObservation("one-" + f.kind(), f.type(), f.kind(), "subject", settings)
                            : new ArtifactObservation("one-" + f.kind(), f.type(), f.kind(), "subject", settings, pii, "AWS_MACIE",
                                    List.of(), 0, null)), List.of(), List.of()));
        }
        capabilities.finalizeRun(tenant, run);
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run));
        return latest(tenant, f.rule(), f.kind());
    }

    private String latest(Tenant tenant, String rule, String kind) {
        String decision = tenantExecution.run(tenant, () -> jdbc.queryForObject("""
                select r.decision from ai_grid_assessments r join ai_security_artifacts a on a.id=r.subject_id
                 where r.policy_id=:rule and a.native_kind=:kind order by r.evaluated_at desc, r.evaluation_as_of desc limit 1
                """, Map.of("rule", "AGCF-" + rule, "kind", kind), String.class));
        return "NO_DECISION".equals(decision) ? "UNKNOWN" : decision;
    }

    private void select(Tenant tenant, String rule) {
        tenantExecution.run(tenant, () -> jdbc.update("""
                insert into ai_grid_policy_selections (tenant_id,policy_id,selection,configuration_source,updated_by)
                values (:tenant,:rule,'ENABLED','TENANT_OVERRIDE','test')
                on conflict (policy_id) do update set selection='ENABLED', configuration_source='TENANT_OVERRIDE'
                """, Map.of("tenant", tenant.getId(), "rule", "AGCF-" + rule)));
    }

    private void parameter(Tenant tenant, String rule, String key, String value) {
        tenantExecution.run(tenant, () -> jdbc.update("""
                insert into ai_grid_policy_parameters (tenant_id,policy_id,parameters_json,updated_by)
                values (:tenant,:rule,cast(:json as jsonb),'test')
                on conflict (policy_id) do update set parameters_json=excluded.parameters_json
                """, Map.of("tenant", tenant.getId(), "rule", "AGCF-" + rule, "json", "{\"" + key + "\":" + value + "}")));
    }

    private UUID connector(Tenant tenant, String provider, String account, String region) {
        return tenantExecution.run(tenant, () -> {
            List<UUID> existing = jdbc.queryForList("select id from ai_security_connector_configs where provider=:p", Map.of("p", provider), UUID.class);
            if (!existing.isEmpty()) return existing.get(0);
            UUID id = UUID.randomUUID();
            jdbc.update("""
                    insert into ai_security_connector_configs
                        (id, tenant_id, provider, account_id, provider_tenant_id, regions_json, resource_families_json, enabled)
                    values (:id, :tenantId, :provider, :account, :directory, cast(:regions as jsonb), '[]'::jsonb, true)
                    """, Map.of("id", id, "tenantId", tenant.getId(), "provider", provider, "account", account,
                    "directory", "AWS".equals(provider) ? account : "azure-test-tenant", "regions", "[\"" + region + "\"]"));
            return id;
        });
    }

    private static Map<String, Object> with(Map<String, Object> base, String key, Object value) {
        Map<String, Object> result = new HashMap<>(base);
        result.put(key, value);
        return result;
    }

    private Tenant provision(String name, String slug) {
        Tenant tenant = tenants.createTenant(name, slug, "pilot", null);
        migrations.provisionNewTenant(tenant);
        return tenant;
    }
}
