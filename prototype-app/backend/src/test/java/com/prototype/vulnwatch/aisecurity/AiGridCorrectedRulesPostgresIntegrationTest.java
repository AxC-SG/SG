package com.prototype.vulnwatch.aisecurity;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ObservationEnvelopeV1;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiGridAssessmentService;
import com.prototype.vulnwatch.aisecurity.service.AiGridCapabilityService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService;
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

/** Runs the live rules (corrected in platform V40, merged in V41 and V42). Unread, old or denied data must never pass or fail. */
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
    @Autowired private AiSecurityApiService api;
    @Autowired private NamedParameterJdbcTemplate jdbc;

    /** Words are written the way the provider writes them. Unknown is a word the rule must not guess about; null means none. */
    private record Fixture(String rule, String family, String type, String kind, String setting, Object bad, Object good, Object unknown) { }

    @Test
    void everyAwsRuleHandlesFailPassMissingOldAndDenied() {
        Tenant tenant = provision("Corrected Aws Co", "corrected-aws-co");
        String models = "BEDROCK_DEPLOYABLE_MODELS";
        String gateway = "AWS_AGENTCORE_GATEWAYS";
        for (Fixture fixture : List.of(
                new Fixture("AGT-003", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "guardrailAttached", false, true, null),
                new Fixture("GRD-003", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "minimumStrength", "MEDIUM", "HIGH", "EXTREME"),
                new Fixture("SVC-001", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "status", "FAILED", "DELETING", "NEW_STATE"),
                new Fixture("AGT-009", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "executionRoleArn", "", "arn:aws:iam::1:role/r", null),
                new Fixture("GRD-001", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "status", "FAILED", "READY", "NEW_STATE"),
                new Fixture("DAT-001", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "kmsKeyArn", "", "arn:aws:kms:k", null),
                new Fixture("GRD-005", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "contextualGroundingFilterCount", 0, 1, null),
                new Fixture("GRD-006", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "deniedTopicCount", 0, 1, null),
                new Fixture("SVC-001", "BEDROCK_KNOWLEDGE_BASES", "KNOWLEDGE_BASE", "AWS_BEDROCK_KNOWLEDGE_BASE", "status", "UPDATE_UNSUCCESSFUL", "ACTIVE", "NEW_STATE"),
                new Fixture("SVC-001", "BEDROCK_DATA_SOURCES", "DATA_SOURCE", "AWS_BEDROCK_DATA_SOURCE", "status", "FAILED", "AVAILABLE", "NEW_STATE"),
                new Fixture("DAT-003", "BEDROCK_KNOWLEDGE_BASES", "KNOWLEDGE_BASE", "AWS_BEDROCK_KNOWLEDGE_BASE", "dataSourceCount", 0, 1, null),
                new Fixture("DAT-004", "S3_EXPOSURE", "DATA_STORE", "AWS_S3_BUCKET", "effectivePublicAccess", true, false, null),
                new Fixture("DAT-001", models, "AI_MODEL", "AWS_BEDROCK_CUSTOM_MODEL", "modelKmsKeyArn", "", "arn:aws:kms:k", null),
                new Fixture("DAT-001", models, "AI_MODEL", "AWS_BEDROCK_IMPORTED_MODEL", "modelKmsKeyArn", "", "arn:aws:kms:k", null),
                new Fixture("MDL-002", models, "AI_MODEL", "AWS_BEDROCK_MODEL", "modelLifecycleStatus", "LEGACY", "ACTIVE", "NEW_STATE"),
                new Fixture("MDL-001", models, "AI_MODEL", "AWS_BEDROCK_MODEL", "modelIdentifier", "bad.model", "good.model", ""),
                new Fixture("MDL-001", models, "AI_MODEL", "AWS_BEDROCK_MODEL", "providerName", "Other", "Amazon", ""),
                new Fixture("SVC-001", models, "AI_MODEL", "AWS_BEDROCK_CUSTOM_MODEL", "status", "Failed", "Active", "NewState"),
                new Fixture("SVC-001", "BEDROCK_MODEL_CUSTOMIZATION_JOBS", OTHER, "AWS_BEDROCK_MODEL_CUSTOMIZATION_JOB", "status", "Failed", "Stopped", "NewState"),
                new Fixture("SVC-001", models, "AI_MODEL", "AWS_BEDROCK_PROVISIONED_MODEL", "status", "Failed", "InService", "NewState"),
                new Fixture("MCP-001", gateway, "MCP_GATEWAY", "AWS_AGENTCORE_GATEWAY", "inboundAuthType", "NONE", "AWS_IAM", "UNKNOWN"),
                new Fixture("AGT-001", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET", "outboundAuthType", "NONE", "OAUTH", "UNKNOWN"),
                new Fixture("SVC-001", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET", "status", "SYNCHRONIZE_UNSUCCESSFUL", "READY", "NEW_STATE"),
                new Fixture("SVC-001", "SAGEMAKER_ENDPOINTS", OTHER, "AWS_SAGEMAKER_ENDPOINT", "status", "Failed", "InService", "NewState"),
                new Fixture("SVC-001", "SAGEMAKER_MODEL_REGISTRY", "AI_MODEL", "AWS_SAGEMAKER_MODEL_PACKAGE", "status", "Failed", "Completed", "NewState"),
                new Fixture("SVC-001", "SAGEMAKER_SPACES", OTHER, "AWS_SAGEMAKER_SPACE", "status", "Update_Failed", "InService", "NewState"),
                new Fixture("SVC-001", "BEDROCK_FLOWS", OTHER, "AWS_BEDROCK_FLOW", "status", "Failed", "NotPrepared", "NewState"),
                new Fixture("GRD-002", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "contentFilterCount", 0, 1, null),
                new Fixture("MCP-001", gateway, "MCP_GATEWAY", "AWS_AGENTCORE_GATEWAY", "inboundAuthType", "NONE", "CUSTOM_JWT", "NEW_TYPE"),
                new Fixture("AGT-001", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET", "outboundAuthType", "NONE", "API_KEY", "NEW_TYPE"),
                new Fixture("AGT-001", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET", "outboundAuthType", "NONE", "GATEWAY_IAM_ROLE", null),
                new Fixture("AGT-002", "LAMBDA_URLS", "SUPPORTING_RESOURCE", "AWS_LAMBDA_FUNCTION", "functionUrlAuthType", "NONE", "AWS_IAM", "NEW_TYPE"),
                new Fixture("AGT-002", "LAMBDA_URLS", "SUPPORTING_RESOURCE", "AWS_LAMBDA_FUNCTION", "functionUrlAuthType", "NONE", "ABSENT", null),
                new Fixture("SVC-003", "BEDROCK_INVOCATION_LOGGING", "ACCOUNT_CONFIGURATION", "AWS_BEDROCK_INVOCATION_LOGGING", "invocationLoggingEnabled", false, true, null),
                new Fixture("AGT-005", "IAM_GLOBAL", "SUPPORTING_RESOURCE", "AWS_IAM_ROLE", "iamWildcardActions", true, false, null),
                new Fixture("AGT-008", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "status", "NOT_PREPARED", "PREPARED", "NEW_STATE"),
                new Fixture("DAT-002", "S3_EXPOSURE", "DATA_STORE", "AWS_S3_BUCKET", "effectivePublicAccess", true, false, null)))
            check(tenant, fixture);
    }

    @Test
    void everyAzureRuleHandlesFailPassMissingOldAndDenied() {
        Tenant tenant = provision("Corrected Azure Co", "corrected-azure-co");
        String accounts = "AZURE_AI_ACCOUNTS";
        for (Fixture fixture : List.of(
                new Fixture("SVC-002", accounts, OTHER, accounts, "localAuthEnabled", true, false, null),
                new Fixture("DAT-001", accounts, OTHER, accounts, "customerManagedKey", false, true, null),
                new Fixture("SVC-003", accounts, OTHER, accounts, "diagnosticLoggingEnabled", false, true, null),
                new Fixture("SVC-004", "AZURE_DIAGNOSTIC_SETTINGS", OTHER, "AZURE_DIAGNOSTIC_SETTINGS", "hasDestination", false, true, null),
                new Fixture("SVC-001", accounts, OTHER, accounts, "provisioningState", "Failed", "Succeeded", "NewState"),
                new Fixture("SVC-001", "AZURE_SEARCH_SERVICES", OTHER, "AZURE_SEARCH_SERVICES", "provisioningState", "failed", "succeeded", "newState"),
                new Fixture("SVC-005", accounts, OTHER, accounts, "tags", Map.of("env", "x"), TAGGED, null),
                new Fixture("SVC-005", "AZURE_SEARCH_SERVICES", OTHER, "AZURE_SEARCH_SERVICES", "tags", Map.of("env", "x"), TAGGED, null),
                new Fixture("GRD-004", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "raiNonBlockingFilterObserved", true, false, null),
                new Fixture("GRD-002", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "raiFilterCount", 0, 2, null),
                new Fixture("AGT-001", "AZURE_FOUNDRY_AGENTS", "MCP_SERVER", "AZURE_FOUNDRY_MCP_SERVER", "foundryAuthAuthoritative", false, true, null),
                new Fixture("SVC-002", "AZURE_ML_ENDPOINTS", OTHER, "AZURE_ML_ENDPOINTS", "mlLocalAuthEnabled", true, false, null),
                new Fixture("SVC-006", accounts, OTHER, accounts, "effectivePublicNetworkExposure", true, false, null),
                new Fixture("SVC-007", accounts, OTHER, accounts, "privateEndpointApproved", false, true, null),
                new Fixture("AGT-006", "AZURE_BOT_SERVICES", "AI_AGENT", "AZURE_BOT_SERVICES", "botManagedIdentityConfigured", false, true, null),
                // Bot channels are scanned once for the subscription; their capability must be too, or AGT-010 never decides.
                new Fixture("AGT-010", "AZURE_BOT_CHANNELS", OTHER, "AZURE_BOT_CHANNELS", "channelName", "SlackChannel", "WebChatChannel", null),
                new Fixture("GRD-008", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "raiPolicyMode", "Asynchronous_filter", "Blocking", ""),
                new Fixture("GRD-008", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "raiBasePolicyName", "team-policy", "Microsoft.DefaultV2", ""),
                new Fixture("MDL-003", "AZURE_FOUNDRY_DEPLOYMENTS", "AI_MODEL", "AZURE_FOUNDRY_DEPLOYMENTS", "modelVersion", "0613", "2024-11-20", ""),
                new Fixture("MDL-003", "AZURE_FOUNDRY_DEPLOYMENTS", "AI_MODEL", "AZURE_FOUNDRY_DEPLOYMENTS", "versionUpgradeOption", "NoAutoUpgrade", "OnceNewDefaultVersionAvailable", ""),
                new Fixture("AGT-007", "AZURE_FOUNDRY_AGENTS", "AI_AGENT", "AZURE_FOUNDRY_AGENTS", "codeInterpreterEnabled", true, false, null),
                new Fixture("SVC-002", "AZURE_SEARCH_SERVICES", OTHER, "AZURE_SEARCH_SERVICES", "searchLocalAuthEnabled", true, false, null),
                new Fixture("MDL-001", "AZURE_FOUNDRY_DEPLOYMENTS", "AI_MODEL", "AZURE_FOUNDRY_DEPLOYMENTS", "modelName", "bad.model", "good.model", ""),
                new Fixture("MDL-001", "AZURE_FOUNDRY_DEPLOYMENTS", "AI_MODEL", "AZURE_FOUNDRY_DEPLOYMENTS", "modelPublisher", "Other", "Microsoft", "")))
            check(tenant, fixture);
    }

    private static final Map<String, Object> TAGGED = Map.of("Owner", "team", "environment", "prod", "criticality", "high");
    /** Rules that decide nothing until the tenant sets their lists. */
    private static final Map<String, String> LISTS = Map.of("MDL-001", "{\"approvedModels\":[\"good.model\"]}",
            "MDL-003", "{\"approvedModelVersions\":[\"2024-11-20\"]}");

    private void check(Tenant tenant, Fixture f) {
        String name = f.rule() + " " + f.kind() + " " + f.setting();
        Map<String, Object> base = switch (f.rule()) {
            case "MDL-001" -> switch (f.setting()) {
                case "providerName" -> Map.of("modelIdentifier", "good.model");
                case "modelIdentifier" -> Map.of("providerName", "Amazon");
                case "modelPublisher" -> Map.of("modelName", "good.model");
                default -> Map.of("modelPublisher", "Microsoft");
            };
            case "MDL-003" -> "modelVersion".equals(f.setting()) ? Map.of("versionUpgradeOption", "OnceNewDefaultVersionAvailable")
                    : Map.of("modelVersion", "2024-11-20");
            case "GRD-008" -> "raiPolicyMode".equals(f.setting()) ? Map.of("raiBasePolicyName", "Microsoft.Default")
                    : Map.of("raiPolicyMode", "Default");
            case "GRD-004" -> Map.of("raiFilterEvidenceComplete", true);
            case "AGT-005" -> Map.of("iamEvidenceAvailable", true);
            case "SVC-007" -> Map.of("effectivePublicNetworkExposure", false);
            default -> Map.of();
        };
        resume(f.rule());
        if (LISTS.containsKey(f.rule())) {
            assertEquals("UNKNOWN", run(tenant, f, with(base, f.setting(), f.good()), Instant.now(), ScopeStatus.COMPLETE), name + " no list");
            parameters(tenant, f.rule(), LISTS.get(f.rule()));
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
        if (LISTS.containsKey(f.rule())) parameters(tenant, f.rule(), "{}");
    }

    /** The policy page saves a list as one text value; the policy must accept it and use it. */
    @Test
    void aSavedListReplacesTheDefaultOne() {
        Tenant tenant = provision("Saved Lists Co", "saved-lists-co");
        Fixture channel = new Fixture("AGT-010", "AZURE_BOT_CHANNELS", OTHER, "AZURE_BOT_CHANNELS", "", null, null, null);
        Fixture filter = new Fixture("GRD-008", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "", null, null, null);
        Fixture model = new Fixture("MDL-003", "AZURE_FOUNDRY_DEPLOYMENTS", "AI_MODEL", "AZURE_FOUNDRY_DEPLOYMENTS", "", null, null, null);
        checkSavedList(tenant, channel, Map.of("channelName", "SlackChannel"), "FAIL",
                Map.of("approvedBotChannels", "DirectLineChannel, SlackChannel"));
        checkSavedList(tenant, filter, Map.of("raiPolicyMode", "Default", "raiBasePolicyName", "team-policy"), "FAIL",
                Map.of("approvedRaiBasePolicies", "Microsoft.Default, team-policy"));
        checkSavedList(tenant, model, Map.of("modelVersion", "2024-11-20", "versionUpgradeOption", "NoAutoUpgrade"), "UNKNOWN",
                Map.of("approvedModelVersions", "2024-11-20", "approvedUpgradeOptions", "NoAutoUpgrade"));
    }

    private void checkSavedList(Tenant tenant, Fixture f, Map<String, Object> settings, String before, Map<String, String> lists) {
        resume(f.rule());
        assertEquals(before, run(tenant, f, settings, Instant.now(), ScopeStatus.COMPLETE), f.rule());
        api.updatePolicyParameters(tenant, "AGCF-" + f.rule(), lists, "tester");
        assertEquals("PASS", run(tenant, f, settings, Instant.now(), ScopeStatus.COMPLETE), f.rule() + " saved list");
        assertEquals(List.of(), open(tenant, f.kind()), f.rule());
    }

    @Test
    void aGuardrailWithNoFiltersIsReportedOnceAndYourMinimumIsUsed() {
        Tenant tenant = provision("Corrected Guardrail Co", "corrected-guardrail-co");
        Fixture weak = new Fixture("GRD-003", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "minimumStrength", null, null, null);
        assertEquals("NOT_APPLICABLE", run(tenant, weak, Map.of("minimumStrength", "NONE", "contentFilterCount", 0), Instant.now(), ScopeStatus.COMPLETE));
        assertEquals("FAIL", latest(tenant, "GRD-002", weak.kind()));
        assertEquals("FAIL", run(tenant, weak, Map.of("minimumStrength", "MEDIUM", "contentFilterCount", 1), Instant.now(), ScopeStatus.COMPLETE));
        parameter(tenant, "GRD-003", "minimumGuardrailStrength", "\"MEDIUM\"");
        assertEquals("PASS", run(tenant, weak, Map.of("minimumStrength", "MEDIUM", "contentFilterCount", 1), Instant.now(), ScopeStatus.COMPLETE));
    }

    @Test
    void oneFaultMakesOneFindingForEachReplacedPair() {
        Tenant tenant = provision("Corrected Pairs Co", "corrected-pairs-co");
        Map<Fixture, Map<String, Object>> faults = Map.of(
                new Fixture("AGT-003", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "", null, null, null), Map.of("guardrailAttached", false),
                new Fixture("GRD-003", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "", null, null, null),
                Map.of("minimumStrength", "LOW", "contentFilterCount", 2),
                new Fixture("DAT-002", "S3_EXPOSURE", "DATA_STORE", "AWS_S3_BUCKET", "", null, null, null), Map.of("effectivePublicAccess", true),
                new Fixture("SVC-002", "AZURE_AI_ACCOUNTS", OTHER, "AZURE_AI_ACCOUNTS", "", null, null, null),
                Map.of("localAuthEnabled", true, "diagnosticLoggingEnabled", true, "tags", TAGGED),
                new Fixture("GRD-004", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "", null, null, null),
                Map.of("raiFilterEvidenceComplete", true, "raiNonBlockingFilterObserved", true, "raiFilterCount", 1));
        faults.forEach((f, settings) -> {
            run(tenant, f, settings, Instant.now(), ScopeStatus.COMPLETE);
            assertEquals(List.of("AGCF-" + f.rule()), open(tenant, f.kind()), f.rule());
        });
        Fixture account = new Fixture("SVC-003", "AZURE_AI_ACCOUNTS", OTHER, "AZURE_AI_ACCOUNTS", "", null, null, null);
        run(tenant, account, Map.of("localAuthEnabled", false, "diagnosticLoggingEnabled", false, "customerManagedKey", true,
                "tags", TAGGED), Instant.now(), ScopeStatus.COMPLETE);
        assertEquals(List.of("AGCF-SVC-003"), open(tenant, account.kind()));
    }

    @Test
    void aPartialOrDeniedIamScanNeverPassesAndNeverClosesAnOpenFinding() {
        Tenant tenant = provision("Partial Scan Co", "partial-scan-co");
        Fixture role = new Fixture("AGT-005", "IAM_GLOBAL", "SUPPORTING_RESOURCE", "AWS_IAM_ROLE", "", null, null, null);
        assertEquals("FAIL", run(tenant, role, Map.of("iamEvidenceAvailable", true, "iamWildcardActions", true),
                Instant.now(), ScopeStatus.COMPLETE));
        assertEquals(List.of("AGCF-AGT-005"), open(tenant, role.kind()));

        // The role's policies could not be read.
        assertEquals("UNKNOWN", run(tenant, role, Map.of("iamEvidenceAvailable", false), Instant.now(), ScopeStatus.PARTIAL));
        assertEquals(List.of("AGCF-AGT-005"), open(tenant, role.kind()), "A denied read must not close the finding");

        // The IAM scan stopped early: this role reads as fixed, but the scan that read it is incomplete.
        assertEquals("UNKNOWN", run(tenant, role, Map.of("iamEvidenceAvailable", true, "iamWildcardActions", false),
                Instant.now(), ScopeStatus.PARTIAL));
        assertEquals(List.of("AGCF-AGT-005"), open(tenant, role.kind()), "A partial scan must not close the finding");

        // Only a complete scan confirms the fix.
        assertEquals("PASS", run(tenant, role, Map.of("iamEvidenceAvailable", true, "iamWildcardActions", false),
                Instant.now(), ScopeStatus.COMPLETE));
        assertEquals(List.of(), open(tenant, role.kind()));
    }

    @Test
    void anOpenServiceIsReportedOnce() {
        Tenant tenant = provision("Corrected Network Co", "corrected-network-co");
        resume("SVC-007");
        Fixture account = new Fixture("SVC-006", "AZURE_AI_ACCOUNTS", OTHER, "AZURE_AI_ACCOUNTS", "", null, null, null);
        run(tenant, account, Map.of("effectivePublicNetworkExposure", true, "privateEndpointApproved", false), Instant.now(), ScopeStatus.COMPLETE);
        assertEquals("FAIL", latest(tenant, "SVC-006", account.kind()));
        assertEquals("NOT_APPLICABLE", latest(tenant, "SVC-007", account.kind()));
    }


    /** The platform V43 hardening rules are paused: a normal scan of a failing resource neither assesses nor opens a finding. */
    @Test
    void pausedHardeningRulesNeverRunLive() {
        Tenant tenant = provision("Paused Hardening Co", "paused-hardening-co");
        run(tenant, new Fixture("DAT-013", "S3_EXPOSURE", "DATA_STORE", "AWS_S3_BUCKET", "", null, null, null),
                Map.of("s3TlsEnforced", false, "s3CustomerManagedKeyConfigured", false), Instant.now(), ScopeStatus.COMPLETE);
        run(tenant, new Fixture("SVC-013", "AZURE_ML_WORKSPACES", OTHER, "AZURE_ML_WORKSPACES", "", null, null, null),
                Map.of("azureMlManagedNetworkEnabled", false), Instant.now(), ScopeStatus.COMPLETE);
        Map<String, Object> ids = Map.of("ids", List.of("AGCF-DAT-013", "AGCF-DAT-014", "AGCF-DAT-015", "AGCF-MDL-005",
                "AGCF-SVC-013", "AGCF-SVC-014", "AGCF-SVC-015"));
        tenantExecution.run(tenant, () -> {
            assertEquals(0, jdbc.queryForObject("select count(*) from ai_grid_assessments where policy_id in (:ids)", ids, Integer.class));
            assertEquals(0, jdbc.queryForObject("select count(*) from findings where policy_id in (:ids)", ids, Integer.class));
            return null;
        });
    }

    private List<String> open(Tenant tenant, String kind) {
        return tenantExecution.run(tenant, () -> jdbc.queryForList("""
                select f.policy_id from findings f join finding_subjects s on s.finding_id=f.id
                  join ai_security_artifacts a on a.id=s.subject_id where f.status='OPEN' and a.native_kind=:kind order by 1
                """, Map.of("kind", kind), String.class));
    }

    private String run(Tenant tenant, Fixture f, Map<String, Object> settings, Instant observedAt, ScopeStatus status) {
        // A provider-neutral rule covers both providers, so the resource kind decides which one is scanned.
        boolean aws = f.kind().startsWith("AWS_");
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
            // Collectors scan IAM, Azure RBAC and Azure bots as one global scope, not per region.
            String scopeRegion = aws ? ("IAM_GLOBAL".equals(family) ? "GLOBAL" : region)
                    : family.endsWith("_GLOBAL") || family.startsWith("AZURE_BOT") ? "GLOBAL" : region;
            String scope = provider + ":" + account + ":" + scopeRegion + ":" + family;
            String pii = "AWS_S3_BUCKET".equals(f.kind()) ? ("DAT-004".equals(f.rule()) ? "SCANNED_PII_FOUND" : "SCANNED_CLEAN") : null;
            observations.ingest(tenant, new ObservationEnvelopeV1(AiSecurityObservationService.CONTRACT_VERSION, run, connector,
                    tenant.getId(), provider, aws ? account : "azure-test-tenant", account, scopeRegion, family, scope, 0, 1,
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
        List<String> decisions = tenantExecution.run(tenant, () -> jdbc.queryForList("""
                select r.decision from ai_grid_assessments r join ai_security_artifacts a on a.id=r.subject_id
                 where r.policy_id=:rule and a.native_kind=:kind order by r.evaluated_at desc, r.evaluation_as_of desc limit 1
                """, Map.of("rule", "AGCF-" + rule, "kind", kind), String.class));
        // A rule that did not run (for example a paused one) has no decision.
        String decision = decisions.isEmpty() ? "NOT_RUN" : decisions.get(0);
        return "NO_DECISION".equals(decision) ? "UNKNOWN" : decision;
    }

    /** Some of these policies ship paused; the platform resumes one before it is checked. */
    private void resume(String rule) {
        jdbc.update("update platform.ai_grid_policy_distribution set paused=false where policy_id=:rule", Map.of("rule", "AGCF-" + rule));
    }

    private void parameter(Tenant tenant, String rule, String key, String value) {
        parameters(tenant, rule, "{\"" + key + "\":" + value + "}");
    }

    private void parameters(Tenant tenant, String rule, String json) {
        tenantExecution.run(tenant, () -> jdbc.update("""
                insert into ai_grid_policy_parameters (tenant_id,policy_id,parameters_json,updated_by)
                values (:tenant,:rule,cast(:json as jsonb),'test')
                on conflict (policy_id) do update set parameters_json=excluded.parameters_json
                """, Map.of("tenant", tenant.getId(), "rule", "AGCF-" + rule, "json", json)));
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
