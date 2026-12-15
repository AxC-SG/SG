package com.prototype.vulnwatch.aisecurity;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ObservationEnvelopeV1;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiGridAssessmentService;
import com.prototype.vulnwatch.aisecurity.service.AiGridCapabilityService;
import com.prototype.vulnwatch.aisecurity.service.AiGridRulePreviewService;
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
import java.util.ArrayList;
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

/** Previews the paused Azure rules and the 2.0.0 previews of live rules. Missing, old or denied data must never pass. */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class AiGridAzureProvenRulesPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_grid_azure_rules");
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
    @Autowired private AiGridRulePreviewService previews;
    @Autowired private com.prototype.vulnwatch.aisecurity.service.AiGridApiService api;
    @Autowired private NamedParameterJdbcTemplate jdbc;

    private record Fixture(String rule, String family, String type, String kind, String setting, Object bad, Object good,
                           Map<String, Object> base, Map<String, Object> list) { }

    @Test
    void everyRuleHandlesFailPassMissingOldAndDenied() {
        Tenant tenant = provision("Azure Rules Co", "azure-rules-co");
        Map<String, Object> ai = Map.of("aiRuntimeRole", true);
        List<Fixture> fixtures = new ArrayList<>();
        // The live rules that the paused duplicates matched are checked in AiGridCorrectedRulesPostgresIntegrationTest.
        fixtures.add(new Fixture("AGT-015", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_IDENTITY", "privilegedRoleScopes", List.of("/subscriptions/s"),
                List.of("/subscriptions/s/resourcegroups/ai/providers/x"), Map.of("aiRuntimeRole", true, "privilegedRoleScopesComplete", true),
                Map.of("approvedAiResourceScopes", "/subscriptions/S/resourceGroups/ai/")));
        fixtures.add(new Fixture("SVC-011", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_RBAC_GLOBAL", "privilegedRole", true, false,
                Map.of("aiResourceAssignment", true, "principalType", "User"), Map.of("approvedPrincipalTypes", "ServicePrincipal")));
        fixtures.add(new Fixture("AGT-016", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_IDENTITY", "canElevateAccess", true, false, ai, Map.of()));
        fixtures.add(new Fixture("DAT-011", "AZURE_SEARCH_DATA_SOURCES", "DATA_SOURCE", "AZURE_SEARCH_DATA_SOURCES", "dataSourceKeyLogin", true, false, Map.of(), Map.of()));
        fixtures.add(new Fixture("DAT-006", "AZURE_STORAGE_ACCOUNTS", "DATA_STORE", "AZURE_STORAGE_ACCOUNTS", "storagePublicBlobAccess", true, false, Map.of(), Map.of()));
        fixtures.add(new Fixture("DAT-012", "AZURE_STORAGE_ACCOUNTS", "DATA_STORE", "AZURE_STORAGE_ACCOUNTS", "storagePrivateNetworkBoundary", false, true, Map.of(), Map.of()));
        fixtures.add(new Fixture("AGT-014", "AZURE_FOUNDRY_AGENT_TOOLS", "AI_TOOL", "AZURE_FOUNDRY_AGENT_TOOLS", "toolType", "mcp", "function",
                Map.of(), Map.of("approvedToolTypes", "function")));
        fixtures.add(new Fixture("SVC-008", "AZURE_ML_DEPLOYMENTS", OTHER, "AZURE_ML_DEPLOYMENTS", "instanceType", "big", "small",
                Map.of(), Map.of("approvedComputeTypes", "small")));
        fixtures.add(new Fixture("SVC-012", "AZURE_ML_ENDPOINTS", OTHER, "AZURE_ML_ENDPOINTS", "routesTraffic", false, true,
                Map.of("provisioningState", "Succeeded"), Map.of()));
        // 2.0.0 previews of live rules: the folded Azure checks.
        fixtures.add(new Fixture("AGT-003@2.0.0", "AZURE_FOUNDRY_DEPLOYMENTS", "AI_MODEL", "AZURE_FOUNDRY_DEPLOYMENTS", "raiPolicyName", "", "strict", Map.of(), Map.of()));
        fixtures.add(new Fixture("AGT-004@2.0.0", "AZURE_FOUNDRY_AGENTS", "AI_AGENT", "AZURE_FOUNDRY_AGENTS", "modelDeployment", "gpt-bad", "gpt-ok",
                Map.of(), Map.of("approvedAgentModels", "gpt-ok")));
        fixtures.add(new Fixture("AGT-005@2.0.0", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_IDENTITY", "highImpactWildcardPermission", true, false, ai, Map.of()));
        fixtures.add(new Fixture("SVC-002@2.0.0", "AZURE_STORAGE_ACCOUNTS", "DATA_STORE", "AZURE_STORAGE_ACCOUNTS", "storageSharedKeyAccess", true, false, Map.of(), Map.of()));
        fixtures.add(new Fixture("SVC-005@2.0.0", "AZURE_AI_ACCOUNTS", OTHER, "AZURE_AI_ACCOUNTS", "tags", Map.of("owner", "t", "environment", "prod"),
                Map.of("owner", "t", "environment", "prod", "criticality", "high"), Map.of(), Map.of()));
        fixtures.add(new Fixture("MCP-002@2.0.0", "AZURE_FOUNDRY_AGENTS", "MCP_SERVER", "AZURE_FOUNDRY_MCP_SERVER", "endpointHost", "bad.example", "good.example",
                Map.of(), Map.of("approvedMcpTargetSubtypes", "MCP", "approvedMcpServerHosts", "good.example")));
        // Platform V43 hardening rules. A setting that was not read is null, which must never pass.
        String storage = "AZURE_STORAGE_ACCOUNTS";
        fixtures.add(new Fixture("DAT-013", storage, "DATA_STORE", storage, "storageSecureTransferTlsBaseline", false, true, Map.of(), Map.of()));
        fixtures.add(new Fixture("DAT-014", storage, "DATA_STORE", storage, "storageCustomerManagedKey", false, true, Map.of(), Map.of()));
        fixtures.add(new Fixture("DAT-014", "AZURE_SEARCH_SERVICES", OTHER, "AZURE_SEARCH_SERVICES", "encryptionCustomerManagedKey", false, true,
                Map.of(), Map.of()));
        fixtures.add(new Fixture("SVC-013", "AZURE_ML_WORKSPACES", OTHER, "AZURE_ML_WORKSPACES", "azureMlManagedNetworkEnabled", false, true,
                Map.of(), Map.of()));
        fixtures.add(new Fixture("SVC-014", "AZURE_ML_DEPLOYMENTS", OTHER, "AZURE_ML_DEPLOYMENTS", "azureMlOutboundEgressRestricted", false, true,
                Map.of(), Map.of()));
        fixtures.add(new Fixture("SVC-015", "AZURE_SEARCH_SERVICES", OTHER, "AZURE_SEARCH_SERVICES", "outboundSharedPrivateLinkConfigured", false, true,
                Map.of(), Map.of()));
        // Each kind is gated by the capability that collects it, so a denied ML workspace or Search read never passes.
        for (String kind : List.of("AZURE_ML_WORKSPACES", "AZURE_SEARCH_SERVICES")) {
            fixtures.add(new Fixture("SVC-001@2.0.0", kind, OTHER, kind, "provisioningState", "Failed", "Succeeded", Map.of(), Map.of()));
            fixtures.add(new Fixture("SVC-006@2.0.0", kind, OTHER, kind, "effectivePublicNetworkExposure", true, false, Map.of(), Map.of()));
            fixtures.add(new Fixture("SVC-007@2.0.0", kind, OTHER, kind, "privateEndpointApproved", false, true,
                    Map.of("effectivePublicNetworkExposure", false), Map.of()));
            fixtures.add(new Fixture("SVC-005@2.0.0", kind, OTHER, kind, "tags", Map.of("owner", "t"),
                    Map.of("owner", "t", "environment", "prod", "criticality", "high"), Map.of(), Map.of()));
        }
        for (Fixture fixture : fixtures) check(tenant, fixture);
    }

    private void check(Tenant tenant, Fixture f) {
        UUID preview = start(tenant, f.rule(), f.list());
        Map<String, Object> bad = with(f.base(), f.setting(), f.bad());
        Map<String, Object> good = with(f.base(), f.setting(), f.good());
        String name = f.rule() + " " + f.kind();
        try {
            assertEquals("FAIL", run(tenant, preview, f, bad, Instant.now(), ScopeStatus.COMPLETE), name);
            assertEquals("PASS", run(tenant, preview, f, good, Instant.now(), ScopeStatus.COMPLETE), name);
            assertEquals("UNKNOWN", run(tenant, preview, f, f.base(), Instant.now(), ScopeStatus.COMPLETE), name + " missing");
            assertEquals("UNKNOWN", run(tenant, preview, f, good, Instant.now().minusSeconds(172_800), ScopeStatus.COMPLETE), name + " old");
            // Denied: the scan sees the resource but not its setting. A pass from an earlier scan must not survive.
            run(tenant, preview, f, good, Instant.now(), ScopeStatus.COMPLETE);
            assertEquals("UNKNOWN", run(tenant, preview, f, with(f.base(), f.setting(), null), Instant.now(), ScopeStatus.PARTIAL), name + " denied");
        } finally {
            previews.end(preview, "platform-owner");
        }
        if (f.list().isEmpty()) return;
        UUID unset = start(tenant, f.rule(), Map.of());
        try {
            assertEquals("UNKNOWN", run(tenant, unset, f, bad, Instant.now(), ScopeStatus.COMPLETE), name + " no list");
        } finally {
            previews.end(unset, "platform-owner");
        }
    }

    @Test
    void oneFaultIsReportedByOneRule() {
        Tenant tenant = provision("Azure One Fault Co", "azure-one-fault-co");
        Map<String, UUID> ids = new HashMap<>();
        for (String rule : List.of("AGT-015", "AGT-016", "AGT-005@2.0.0")) ids.put(rule, start(tenant, rule,
                "AGT-015".equals(rule) ? Map.of("approvedAiResourceScopes", "/subscriptions/s/resourcegroups/ai") : Map.of()));
        try {
            Fixture identity = new Fixture("", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_IDENTITY", "", null, null, Map.of(), Map.of());
            Map<String, Object> owner = Map.of("aiRuntimeRole", true, "canElevateAccess", true, "highImpactWildcardPermission", true,
                    "privilegedRoleScopes", List.of("/subscriptions/s"), "privilegedRoleScopesComplete", true);
            scan(tenant, identity, owner, Instant.now(), ScopeStatus.COMPLETE);
            assertEquals("FAIL", decision(tenant, ids.get("AGT-016")));
            assertEquals("NOT_APPLICABLE", decision(tenant, ids.get("AGT-015")));
            // The wildcard preview leaves the identity to the rule about raising access, as AGCF-AZR-036 did.
            assertEquals("NOT_APPLICABLE", decision(tenant, ids.get("AGT-005@2.0.0")));
            // An identity that no AI resource runs as is outside these rules.
            Map<String, Object> other = new HashMap<>(owner);
            other.remove("aiRuntimeRole");
            scan(tenant, identity, other, Instant.now(), ScopeStatus.COMPLETE);
            for (String rule : List.of("AGT-015", "AGT-016", "AGT-005@2.0.0")) assertEquals("NOT_APPLICABLE", decision(tenant, ids.get(rule)));
            // One unapproved place fails even when the list is incomplete; approved ones alone do not pass it.
            scan(tenant, identity, Map.of("aiRuntimeRole", true, "privilegedRoleScopes", List.of("/subscriptions/s/resourcegroups/ai-two"),
                    "privilegedRoleScopesComplete", false), Instant.now(), ScopeStatus.COMPLETE);
            assertEquals("FAIL", decision(tenant, ids.get("AGT-015")));
            scan(tenant, identity, Map.of("aiRuntimeRole", true, "privilegedRoleScopes", List.of("/subscriptions/s/resourcegroups/ai"),
                    "privilegedRoleScopesComplete", false), Instant.now(), ScopeStatus.COMPLETE);
            assertEquals("UNKNOWN", decision(tenant, ids.get("AGT-015")));
        } finally {
            ids.values().forEach(id -> previews.end(id, "platform-owner"));
        }
    }

    @Test
    void aRuleWithNothingToCheckIsNotAssessed() {
        Tenant tenant = provision("Azure Empty Co", "azure-empty-co");
        assertEquals(List.of(), api.latestAssessmentStates(tenant), "A cloud that was never scanned makes no claim");
        scan(tenant, new Fixture("", "AZURE_RAI_POLICIES", "AI_GUARDRAIL", "AZURE_RAI_POLICIES", "", null, null, Map.of(), Map.of()),
                Map.of("raiFilterEvidenceComplete", false), Instant.now(), ScopeStatus.COMPLETE);
        Map<String, Boolean> states = api.latestAssessmentStates(tenant).stream().collect(java.util.stream.Collectors.toMap(
                state -> state.policyId(), state -> state.noMatchingResource()));
        assertEquals(true, states.get("AGCF-SVC-002"));
        assertEquals(false, states.getOrDefault("AGCF-GRD-004", false));
        assertEquals(false, states.keySet().stream().anyMatch(id -> Set.of("AGCF-AGT-009", "AGCF-GRD-005", "AGCF-DAT-002").contains(id)),
                "AWS rules make no claim about an Azure scan");
    }

    private UUID start(Tenant tenant, String rule, Map<String, Object> list) {
        String[] id = (rule.contains("@") ? rule : rule + "@1.0.0").split("@");
        return previews.start("AGCF-" + id[0], new AiGridRulePreviewService.StartCommand(id[1], List.of(tenant.getId()),
                "azure", list), "platform-owner").id();
    }

    private String run(Tenant tenant, UUID preview, Fixture f, Map<String, Object> settings, Instant observedAt, ScopeStatus status) {
        scan(tenant, f, settings, observedAt, status);
        return decision(tenant, preview, f.kind());
    }

    private void scan(Tenant tenant, Fixture f, Map<String, Object> settings, Instant observedAt, ScopeStatus status) {
        UUID run = runs.start(tenant).getId();
        UUID connector = connector(tenant);
        boolean global = f.family().startsWith("AZURE_RBAC") || f.family().startsWith("AZURE_BOT");
        String region = global ? "GLOBAL" : "eastus";
        boolean account = "AZURE_AI_ACCOUNTS".equals(f.family());
        capabilities.registerRun(tenant, run, "AZURE", connector, "sub", List.of("eastus"),
                account ? List.of(f.family()) : List.of("AZURE_AI_ACCOUNTS", f.family()));
        String scope = "AZURE:sub:" + region + ":" + f.family();
        String accounts = "AZURE:sub:eastus:AZURE_AI_ACCOUNTS";
        if (!account) observations.ingest(tenant, new ObservationEnvelopeV1(AiSecurityObservationService.CONTRACT_VERSION, run,
                connector, tenant.getId(), "AZURE", "azure-test-tenant", "sub", "eastus", "AZURE_AI_ACCOUNTS", accounts, 0, 1,
                run + ":" + accounts + ":0", "accounts" + run, observedAt, ScopeStatus.COMPLETE, List.of(), List.of(), List.of()));
        observations.ingest(tenant, new ObservationEnvelopeV1(AiSecurityObservationService.CONTRACT_VERSION, run, connector,
                tenant.getId(), "AZURE", "azure-test-tenant", "sub", region, f.family(), scope, 0, 1, run + ":" + scope + ":0",
                f.family() + run, observedAt, status,
                List.of(new ArtifactObservation("one-" + f.kind(), f.type(), f.kind(), "subject", settings)), List.of(), List.of()));
        capabilities.finalizeRun(tenant, run);
        Set<String> rules = Set.of("AGT-003", "AGT-004", "AGT-005", "AGT-014", "AGT-015", "AGT-016", "DAT-006", "DAT-011", "DAT-012",
                        "MCP-002", "SVC-001", "SVC-002", "SVC-005", "SVC-006", "SVC-007", "SVC-008", "SVC-011", "SVC-012",
                        "DAT-013", "DAT-014", "SVC-013", "SVC-014", "SVC-015")
                .stream().map(rule -> "AGCF-" + rule).collect(java.util.stream.Collectors.toSet());
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run, rules));
    }

    private String decision(Tenant tenant, UUID preview) {
        return decision(tenant, preview, "%");
    }

    private String decision(Tenant tenant, UUID preview, String kind) {
        List<String> raw = tenantExecution.run(tenant, () -> jdbc.queryForList(
                "select r.decision from ai_grid_preview_results r join ai_security_artifacts a on a.id=r.artifact_id"
                        + " where r.preview_id=:id and a.native_kind like :kind", Map.of("id", preview, "kind", kind), String.class));
        assertEquals(1, raw.size());
        return "NO_DECISION".equals(raw.get(0)) ? "UNKNOWN" : raw.get(0);
    }

    private UUID connector(Tenant tenant) {
        return tenantExecution.run(tenant, () -> {
            List<UUID> existing = jdbc.queryForList("select id from ai_security_connector_configs where provider='AZURE'", Map.of(), UUID.class);
            if (!existing.isEmpty()) return existing.get(0);
            UUID id = UUID.randomUUID();
            jdbc.update("""
                    insert into ai_security_connector_configs
                        (id, tenant_id, provider, account_id, provider_tenant_id, regions_json, resource_families_json, enabled)
                    values (:id, :tenantId, 'AZURE', 'sub', 'azure-test-tenant', '["eastus"]'::jsonb, '[]'::jsonb, true)
                    """, Map.of("id", id, "tenantId", tenant.getId()));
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
