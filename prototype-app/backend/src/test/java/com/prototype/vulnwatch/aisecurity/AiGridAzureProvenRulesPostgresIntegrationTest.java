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

/** Runs the shipped Azure 2.0.0 rules. Missing, old or denied data must never pass. */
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
        for (String[] kind : List.of(new String[] {"AZURE_AI_ACCOUNTS"}, new String[] {"AZURE_ML_WORKSPACES"}, new String[] {"AZURE_SEARCH_SERVICES"})) {
            fixtures.add(new Fixture("001", kind[0], OTHER, kind[0], "effectivePublicNetworkExposure", true, false, Map.of(), Map.of()));
            fixtures.add(new Fixture("002", kind[0], OTHER, kind[0], "privateEndpointApproved", false, true, Map.of(), Map.of()));
        }
        fixtures.add(new Fixture("018", "AZURE_FOUNDRY_AGENTS", "AI_AGENT", "AZURE_FOUNDRY_AGENTS", "modelDeployment", "gpt-x", "gpt-ok",
                Map.of(), Map.of("approvedModelDeployments", "gpt-ok")));
        fixtures.add(new Fixture("019", "AZURE_FOUNDRY_AGENTS", "MCP_SERVER", "AZURE_FOUNDRY_MCP_SERVER", "foundryAuthAuthoritative", false, true, Map.of(), Map.of()));
        for (String bot : List.of("027", "028")) fixtures.add(new Fixture(bot, "AZURE_BOT_SERVICES", "AI_AGENT", "AZURE_BOT_SERVICES",
                "botManagedIdentityConfigured", false, true, Map.of(), Map.of()));
        fixtures.add(new Fixture("030", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_IDENTITY", "privilegedRoleScopes", List.of("/subscriptions/s"),
                List.of("/subscriptions/s/resourcegroups/ai/providers/x"), Map.of("aiRuntimeRole", true, "privilegedRoleScopesComplete", true),
                Map.of("approvedAiResourceScopes", "/subscriptions/S/resourceGroups/ai/")));
        fixtures.add(new Fixture("031", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_RBAC_GLOBAL", "privilegedRole", true, false,
                Map.of("aiResourceAssignment", true, "principalType", "User"), Map.of("approvedPrincipalTypes", "ServicePrincipal")));
        fixtures.add(new Fixture("035", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_IDENTITY", "canElevateAccess", true, false, ai, Map.of()));
        fixtures.add(new Fixture("036", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_IDENTITY", "highImpactWildcardPermission", true, false, ai, Map.of()));
        fixtures.add(new Fixture("040", "AZURE_SEARCH_DATA_SOURCES", "DATA_SOURCE", "AZURE_SEARCH_DATA_SOURCES", "dataSourceKeyLogin", true, false, Map.of(), Map.of()));
        fixtures.add(new Fixture("048", "AZURE_STORAGE_ACCOUNTS", "DATA_STORE", "AZURE_STORAGE_ACCOUNTS", "storagePublicBlobAccess", true, false, Map.of(), Map.of()));
        fixtures.add(new Fixture("049", "AZURE_STORAGE_ACCOUNTS", "DATA_STORE", "AZURE_STORAGE_ACCOUNTS", "storageSharedKeyAccess", true, false, Map.of(), Map.of()));
        fixtures.add(new Fixture("052", "AZURE_STORAGE_ACCOUNTS", "DATA_STORE", "AZURE_STORAGE_ACCOUNTS", "storagePrivateNetworkBoundary", false, true, Map.of(), Map.of()));
        fixtures.add(new Fixture("009", "AZURE_AI_ACCOUNTS", OTHER, "AZURE_AI_ACCOUNTS", "tags", Map.of("environment", "prod"),
                Map.of("environment", "prod", "criticality", "high"), Map.of(), Map.of()));
        fixtures.add(new Fixture("012", "AZURE_FOUNDRY_DEPLOYMENTS", "AI_MODEL", "AZURE_FOUNDRY_DEPLOYMENTS", "raiPolicyName", "", "strict", Map.of(), Map.of()));
        fixtures.add(new Fixture("017", "AZURE_FOUNDRY_AGENTS", "AI_AGENT", "AZURE_FOUNDRY_AGENTS", "codeInterpreterEnabled", true, false, Map.of(), Map.of()));
        fixtures.add(new Fixture("021", "AZURE_FOUNDRY_AGENT_TOOLS", "AI_TOOL", "AZURE_FOUNDRY_AGENT_TOOLS", "toolType", "mcp", "function",
                Map.of(), Map.of("approvedToolTypes", "function")));
        fixtures.add(new Fixture("022", "AZURE_ML_ENDPOINTS", OTHER, "AZURE_ML_ENDPOINTS", "mlLocalAuthEnabled", true, false, Map.of(), Map.of()));
        fixtures.add(new Fixture("024", "AZURE_ML_DEPLOYMENTS", OTHER, "AZURE_ML_DEPLOYMENTS", "instanceType", "big", "small",
                Map.of("model", "m1"), Map.of("approvedComputeTypes", "small", "approvedModelReferences", "m1")));
        fixtures.add(new Fixture("024", "AZURE_ML_DEPLOYMENTS", OTHER, "AZURE_ML_DEPLOYMENTS", "model", "m2", "m1",
                Map.of("instanceType", "small"), Map.of("approvedComputeTypes", "small", "approvedModelReferences", "m1")));
        fixtures.add(new Fixture("026", "AZURE_SEARCH_SERVICES", OTHER, "AZURE_SEARCH_SERVICES", "searchLocalAuthEnabled", true, false, Map.of(), Map.of()));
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
            // ML workspaces and search services keep their last reading for 24 hours, like every rule without its own permission.
            if (Set.of("AZURE_ML_WORKSPACES", "AZURE_SEARCH_SERVICES").contains(f.kind()) && !"026".equals(f.rule())) return;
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
        for (String rule : List.of("001", "002", "027", "028", "030", "035", "036")) ids.put(rule, start(tenant, rule,
                "030".equals(rule) ? Map.of("approvedAiResourceScopes", "/subscriptions/s/resourcegroups/ai") : Map.of()));
        try {
            Fixture account = new Fixture("", "AZURE_AI_ACCOUNTS", OTHER, "AZURE_AI_ACCOUNTS", "", null, null, Map.of(), Map.of());
            scan(tenant, account, Map.of("effectivePublicNetworkExposure", true, "privateEndpointApproved", false), Instant.now(), ScopeStatus.COMPLETE);
            assertEquals("FAIL", decision(tenant, ids.get("001")));
            assertEquals("NOT_APPLICABLE", decision(tenant, ids.get("002")));

            Fixture identity = new Fixture("", "AZURE_RBAC_GLOBAL", OTHER, "AZURE_IDENTITY", "", null, null, Map.of(), Map.of());
            Map<String, Object> owner = Map.of("aiRuntimeRole", true, "canElevateAccess", true, "highImpactWildcardPermission", true,
                    "privilegedRoleScopes", List.of("/subscriptions/s"), "privilegedRoleScopesComplete", true);
            scan(tenant, identity, owner, Instant.now(), ScopeStatus.COMPLETE);
            assertEquals("FAIL", decision(tenant, ids.get("035")));
            assertEquals("NOT_APPLICABLE", decision(tenant, ids.get("036")));
            assertEquals("NOT_APPLICABLE", decision(tenant, ids.get("030")));
            // An identity that no AI resource runs as is outside these rules.
            Map<String, Object> other = new HashMap<>(owner);
            other.remove("aiRuntimeRole");
            scan(tenant, identity, other, Instant.now(), ScopeStatus.COMPLETE);
            for (String rule : List.of("030", "035", "036")) assertEquals("NOT_APPLICABLE", decision(tenant, ids.get(rule)));
            // One unapproved place fails even when the list is incomplete; approved ones alone do not pass it.
            scan(tenant, identity, Map.of("aiRuntimeRole", true, "privilegedRoleScopes", List.of("/subscriptions/s/resourcegroups/ai-two"),
                    "privilegedRoleScopesComplete", false), Instant.now(), ScopeStatus.COMPLETE);
            assertEquals("FAIL", decision(tenant, ids.get("030")));
            scan(tenant, identity, Map.of("aiRuntimeRole", true, "privilegedRoleScopes", List.of("/subscriptions/s/resourcegroups/ai"),
                    "privilegedRoleScopesComplete", false), Instant.now(), ScopeStatus.COMPLETE);
            assertEquals("UNKNOWN", decision(tenant, ids.get("030")));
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
        assertEquals(true, states.get("AZURE_AI_LOCAL_AUTH_ENABLED"));
        assertEquals(false, states.getOrDefault("AZURE_RAI_POLICY_NON_BLOCKING_FILTER", false));
        assertEquals(false, states.keySet().stream().anyMatch(id -> id.startsWith("AGCF-AWS")));
    }

    private UUID start(Tenant tenant, String rule, Map<String, Object> list) {
        return previews.start("AGCF-AZR-" + rule, new AiGridRulePreviewService.StartCommand("2.0.0", List.of(tenant.getId()),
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
        // Rules 001 and 002 always need the AI account permission, whichever resource they judge.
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
        Set<String> rules = Set.of("001", "002", "018", "019", "027", "028", "030", "031", "035", "036", "040", "048", "049", "052",
                "009", "012", "017", "021", "022", "024", "026")
                .stream().map(rule -> "AGCF-AZR-" + rule).collect(java.util.stream.Collectors.toSet());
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
