package com.prototype.vulnwatch.aisecurity.azure;

import com.azure.core.credential.TokenCredential;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.azure.AiSecurityAzureConnectorService.ConnectorSecret;
import com.prototype.vulnwatch.aisecurity.azure.AzureAiManagementClient.AzureApiFailure;
import com.prototype.vulnwatch.aisecurity.azure.AzureAiManagementClient.AzureApiException;
import com.prototype.vulnwatch.aisecurity.azure.AzureAiManagementClient.AzureResource;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.Diagnostic;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ObservationEnvelopeV1;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.RelationshipObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityDiscoveryProvider;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityObservationService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityConnectorFeatureFlagService;
import com.prototype.vulnwatch.aisecurity.service.AiAgentExecutionIngestionService;
import com.prototype.vulnwatch.aisecurity.service.AiSecuritySyncRunFacade;
import com.prototype.vulnwatch.aisecurity.service.AiGridBudgetService;
import com.prototype.vulnwatch.aisecurity.service.AiGridCapabilityService;
import com.prototype.vulnwatch.aisecurity.service.AiGridProviderCallCounter;
import com.prototype.vulnwatch.aisecurity.service.AiGridRunMetricsService;
import com.prototype.vulnwatch.domain.SyncRun;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.IngestionJobService;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.net.URI;
import java.time.Instant;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class AzureAiDiscoveryService implements AiSecurityDiscoveryProvider {
    private final AzureRaiPolicyAnalyzer raiPolicyAnalyzer = new AzureRaiPolicyAnalyzer();

    private static final Set<String> SEARCH_DATA_FAMILIES = Set.of(
            "AZURE_SEARCH_INDEXES",
            "AZURE_SEARCH_SKILLSETS",
            "AZURE_SEARCH_INDEXERS",
            "AZURE_SEARCH_DATA_SOURCES",
            "AZURE_SEARCH_KNOWLEDGE_BASES",
            "AZURE_SEARCH_KNOWLEDGE_SOURCES");

    /** Search data source types that are databases, and the Azure provider a private link to one names. */
    private static final Map<String, String> SEARCH_DATABASE_PROVIDERS = Map.of(
            "azuresql", "microsoft.sql", "cosmosdb", "microsoft.documentdb", "mysql", "microsoft.dbformysql");

    private static final List<String> AI_RESOURCE_FAMILIES = List.of("AZURE_AI_ACCOUNTS", "AZURE_FOUNDRY_PROJECTS",
            "AZURE_ML_WORKSPACES", "AZURE_SEARCH_SERVICES", "AZURE_BOT_SERVICES");

    private final AiSecurityAzureConnectorService connectors;
    private final AiSecurityAzureCredentialService credentials;
    private final AzureAiManagementClient azure;
    private final AiSecurityAzureAdmissionService admission;
    private final AiSecurityObservationService observations;
    private final AiSecuritySyncRunFacade runs;
    private final AzurePolicyPermissionMatrix permissionMatrix;
    private final AiSecurityAzureKillSwitchService killSwitches;
    private final AiSecurityAzureMetrics metrics;
    private final AiGridBudgetService budgets;
    private final AiGridProviderCallCounter providerCalls;
    private final AiGridRunMetricsService runMetrics;
    private final AiGridCapabilityService capabilities;
    private final ObjectMapper objectMapper;
    private final boolean enabled;
    private final boolean foundryAgentsEnabled;
    private final boolean classicFoundryAgentsEnabled;
    private final boolean searchDataPlaneEnabled;
    private final boolean purviewPiiEnabled;
    private final boolean runtimeEnabled;
    private final long providerCallCeiling;
    private final AzurePurviewClassificationClient purview;
    private final AiAgentExecutionIngestionService runtimeIngestion;
    private final AiSecurityConnectorFeatureFlagService featureFlags;

    public AzureAiDiscoveryService(
            AiSecurityAzureConnectorService connectors,
            AiSecurityAzureCredentialService credentials,
            AzureAiManagementClient azure,
            AiSecurityAzureAdmissionService admission,
            AiSecurityObservationService observations,
            AiSecuritySyncRunFacade runs,
            AzurePolicyPermissionMatrix permissionMatrix,
            AiSecurityAzureKillSwitchService killSwitches,
            AiSecurityAzureMetrics metrics,
            AiGridBudgetService budgets,
            AiGridProviderCallCounter providerCalls,
            AiGridRunMetricsService runMetrics,
            AiGridCapabilityService capabilities,
            ObjectMapper objectMapper,
            AzurePurviewClassificationClient purview,
            AiAgentExecutionIngestionService runtimeIngestion,
            AiSecurityConnectorFeatureFlagService featureFlags,
            @Value("${app.ai-security.azure.enabled:false}") boolean enabled,
            @Value("${app.ai-security.azure.foundry-agents.enabled:false}") boolean foundryAgentsEnabled,
            @Value("${app.ai-security.azure.classic-foundry-agents.enabled:false}") boolean classicFoundryAgentsEnabled,
            @Value("${app.ai-security.azure.search-data-plane.enabled:false}") boolean searchDataPlaneEnabled,
            @Value("${app.ai-security.azure.purview-pii.enabled:false}") boolean purviewPiiEnabled,
            @Value("${app.ai-security.runtime.enabled:false}") boolean runtimeEnabled,
            @Value("${app.ai-security.provider-call-ceiling:10000}") long providerCallCeiling
    ) {
        this.connectors = connectors;
        this.credentials = credentials;
        this.azure = azure;
        this.admission = admission;
        this.observations = observations;
        this.runs = runs;
        this.permissionMatrix = permissionMatrix;
        this.killSwitches = killSwitches;
        this.metrics = metrics;
        this.budgets = budgets;
        this.providerCalls = providerCalls;
        this.runMetrics = runMetrics;
        this.capabilities = capabilities;
        this.objectMapper = objectMapper;
        this.purview = purview;
        this.runtimeIngestion = runtimeIngestion;
        this.featureFlags = featureFlags;
        this.enabled = enabled;
        this.foundryAgentsEnabled = foundryAgentsEnabled;
        this.classicFoundryAgentsEnabled = classicFoundryAgentsEnabled;
        this.searchDataPlaneEnabled = searchDataPlaneEnabled;
        this.purviewPiiEnabled = purviewPiiEnabled;
        this.runtimeEnabled = runtimeEnabled;
        this.providerCallCeiling = providerCallCeiling;
    }

    @Override
    public String provider() {
        return "AZURE";
    }

    @Override
    public String jobType() {
        return IngestionJobService.JOB_TYPE_AI_SECURITY_AZURE_DISCOVERY;
    }

    @Override
    public Object discover(Tenant tenant, UUID connectorId) {
        if (!enabled) {
            metrics.recordRun("disabled");
            throw new IllegalStateException("Azure AI Security discovery is disabled");
        }
        try {
            killSwitches.assertDiscoveryAllowed(tenant.getId(), connectorId);
        } catch (AiSecurityAzureKillSwitchService.DiscoveryDisabledException exception) {
            metrics.recordRun("disabled");
            throw exception;
        }
        ConnectorSecret connector = connectors.secret(tenant, connectorId);
        var profile = credentials.secret(tenant, connector.credentialProfileId());
        if (!profile.azureTenantId().equalsIgnoreCase(connector.azureTenantId())) {
            throw new IllegalArgumentException("Azure credential tenant does not match connector tenant");
        }

        List<String> families = effectiveFamilies(tenant, connector);
        SyncRun run = runs.start(
                tenant,
                AiSecuritySyncRunFacade.AZURE_SYNC_TYPE,
                json(Map.of(
                        "provider", "AZURE",
                        "connectorId", connector.id(),
                        "subscriptionId", connector.subscriptionId(),
                        "families", families)));
        Instant startedAt = Instant.now();
        int observed = 0;
        int incomplete = 0;
        capabilities.registerRun(tenant, run.getId(), "AZURE", connector.id(), connector.subscriptionId(),
                connector.regions(), families);
        try (var measurement = providerCalls.begin(providerCallCeiling)) {
            try {
                budgets.admit(tenant, run.getId(), "AZURE", families, "*", "*");
                try (var permit = admission.acquire(connector.subscriptionId())) {
                    TokenCredential credential = credentials.tokenCredential(profile);
                    var snapshot = azure.discover(
                            credential,
                            connector.subscriptionId(),
                            Set.copyOf(families),
                            foundryAgentsEnabled, tenant);
                    Map<String, AzureResource> allResources = index(snapshot.resources());
                    for (String family : families) {
                        for (ScopePayload payload : payloads(family, connector, credential, snapshot, allResources)) {
                            observations.ingest(tenant, envelope(tenant, connector, run.getId(), payload));
                            metrics.recordScope(payload.family(), payload.status().name());
                            observed += payload.artifacts().size();
                            if (payload.status() != ScopeStatus.COMPLETE) {
                                incomplete++;
                            }
                        }
                    }

                }
                int persistedArtifacts = observations.countPersistedArtifacts(tenant, run.getId());
                capabilities.finalizeRun(tenant, run.getId());
                runMetrics.recordProviderCalls(tenant, run.getId(), "AZURE", measurement.count());
                budgets.reconcile(tenant, run.getId(), "AZURE");
                runs.complete(tenant.getId(), run.getId(), persistedArtifacts, incomplete, json(Map.of(
                        "provider", "AZURE",
                        "connectorId", connector.id(),
                        "subscriptionId", connector.subscriptionId(),
                        "families", families,
                        "providerApiCalls", measurement.count())));
                metrics.recordRun("completed");
                return new DiscoveryResult(run.getId(), persistedArtifacts, incomplete);
            } catch (Exception exception) {
                capabilities.finalizeRun(tenant, run.getId());
                runMetrics.recordProviderCalls(tenant, run.getId(), "AZURE", measurement.count());
                budgets.reconcile(tenant, run.getId(), "AZURE");
                runs.fail(tenant.getId(), run.getId(), "Azure AI Security discovery failed: "
                        + exception.getClass().getSimpleName());
                metrics.recordRun("failed");
                throw exception;
            }
        } finally {
            metrics.recordRunDuration(Duration.between(startedAt, Instant.now()));
        }
    }

    /** Feature-gated families are opt-in at runtime; stored connector selections remain backward compatible. */
    private List<String> effectiveFamilies(Tenant tenant, ConnectorSecret connector) {
        LinkedHashSet<String> families = new LinkedHashSet<>(connector.resourceFamilies());
        families.removeAll(Set.of("AZURE_ML_JOBS", "AZURE_ML_PIPELINES"));
        families.removeAll(Set.of("AZURE_FOUNDRY_AGENTS", "AZURE_FOUNDRY_AGENT_VERSIONS", "AZURE_FOUNDRY_AGENT_ROUTES", "AZURE_FOUNDRY_AGENT_APPLICATIONS", "AZURE_FOUNDRY_AGENT_DEPLOYMENTS", "AZURE_FOUNDRY_AGENT_TOOLS"));
        families.removeAll(Set.of("AZURE_CLASSIC_FOUNDRY_AGENTS", "AZURE_CLASSIC_FOUNDRY_AGENT_VERSIONS", "AZURE_CLASSIC_FOUNDRY_AGENT_TOOLS"));
        if (featureFlags.enabled(tenant, AiSecurityConnectorFeatureFlagService.Feature.AZURE_NEW_FOUNDRY, foundryAgentsEnabled)) {
            families.add("AZURE_FOUNDRY_AGENTS");
            families.add("AZURE_FOUNDRY_AGENT_VERSIONS");
            families.add("AZURE_FOUNDRY_AGENT_ROUTES");
            families.add("AZURE_FOUNDRY_AGENT_APPLICATIONS");
            families.add("AZURE_FOUNDRY_AGENT_DEPLOYMENTS");
            families.add("AZURE_FOUNDRY_AGENT_TOOLS");
        }
        if (featureFlags.enabled(tenant, AiSecurityConnectorFeatureFlagService.Feature.AZURE_CLASSIC_FOUNDRY, classicFoundryAgentsEnabled)) {
            families.add("AZURE_CLASSIC_FOUNDRY_AGENTS");
            families.add("AZURE_CLASSIC_FOUNDRY_AGENT_VERSIONS");
            families.add("AZURE_CLASSIC_FOUNDRY_AGENT_TOOLS");
        }
        if (searchDataPlaneEnabled) {
            families.addAll(SEARCH_DATA_FAMILIES);
            // Stable backing-store IDs are resolved from Search definitions without requiring
            // Purview. When Purview is disabled the resulting store remains explicitly NOT_SCANNED.
            families.add("AZURE_STORAGE_ACCOUNTS");
            families.add("AZURE_FABRIC_CAPACITIES");
        }
        if (purviewPiiEnabled) {
            families.add("AZURE_STORAGE_ACCOUNTS");
            families.add("AZURE_FOUNDRY_CONNECTIONS");
        }
        return List.copyOf(families);
    }

    private List<ScopePayload> payloads(
            String family,
            ConnectorSecret connector,
            TokenCredential credential,
            AzureAiManagementClient.DiscoverySnapshot snapshot,
            Map<String, AzureResource> allResources
    ) {
        List<String> regions = scopeRegions(family, connector, snapshot.resources().getOrDefault(family, List.of()));
        if (regions.isEmpty()) {
            return List.of(new ScopePayload(
                    family,
                    "GLOBAL",
                    ScopeStatus.PARTIAL,
                    List.of(),
                    List.of(),
                    List.of(diagnostic(
                            "INVALID_CONFIGURATION",
                            "At least one Azure region is required for regional discovery",
                            false,
                            family))));
        }
        List<ScopePayload> payloads = new ArrayList<>();
        for (String region : regions) {
            payloads.add(payload(family, region, snapshot, allResources, connector, credential));
        }
        return payloads;
    }

    private ScopePayload payload(
            String family,
            String region,
            AzureAiManagementClient.DiscoverySnapshot snapshot,
            Map<String, AzureResource> allResources,
            ConnectorSecret connector,
            TokenCredential credential
    ) {
        if (killSwitches.isResourceFamilyDisabled(family)) {
            return unsupported(family, region, "DISABLED_BY_KILL_SWITCH",
                    "Azure AI Security discovery is disabled for this resource family");
        }
        if (("AZURE_FOUNDRY_AGENTS".equals(family) || "AZURE_FOUNDRY_AGENT_TOOLS".equals(family) || "AZURE_FOUNDRY_AGENT_ROUTES".equals(family))
                && !foundryAgentsEnabled) {
            return unsupported(family, region, "UNSUPPORTED_API_VERSION",
                    "Foundry agent preview discovery is disabled");
        }
        if (family.startsWith("AZURE_CLASSIC_FOUNDRY_AGENT") && !classicFoundryAgentsEnabled) {
            return unsupported(family, region, "FEATURE_DISABLED",
                    "Classic Foundry Assistants discovery is disabled");
        }
        if (SEARCH_DATA_FAMILIES.contains(family) && !searchDataPlaneEnabled) {
            return unsupported(family, region, "FEATURE_DISABLED",
                    "Azure AI Search definition-only discovery is disabled pending certification");
        }
        AzureApiFailure failure = snapshot.failures().get(family);
        if (("AZURE_FOUNDRY_AGENTS".equals(family) || "AZURE_FOUNDRY_AGENT_TOOLS".equals(family) || "AZURE_FOUNDRY_AGENT_ROUTES".equals(family))
                && failure != null && failure.statusCode() == 404
                && snapshot.resources().getOrDefault(family, List.of()).isEmpty()) {
            return unsupported(family, region, "UNSUPPORTED_API_VERSION",
                    "Foundry agent preview endpoint is unavailable for this project or API version");
        }
        List<AzureResource> familyResources;
        if ("AZURE_FOUNDRY_AGENT_TOOLS".equals(family)) {
            familyResources = agentTools(snapshot.resources().getOrDefault("AZURE_FOUNDRY_AGENT_VERSIONS", List.of()));
        } else if ("AZURE_CLASSIC_FOUNDRY_AGENT_TOOLS".equals(family)) {
            familyResources = agentTools(snapshot.resources().getOrDefault("AZURE_CLASSIC_FOUNDRY_AGENT_VERSIONS", List.of()));
        } else {
            familyResources = snapshot.resources().getOrDefault(family, List.of());
        }
        List<AzureResource> resources = familyResources.stream()
                .filter(resource -> isGlobalFamily(family) || region.equalsIgnoreCase(resource.location()))
                .toList();
        List<ArtifactObservation> artifacts = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        Set<String> included = new LinkedHashSet<>();
        for (AzureResource resource : resources) {
            // Storage is inventory only when a provider definition directly references it.
            if ("AZURE_STORAGE_ACCOUNTS".equals(family) || "AZURE_FABRIC_CAPACITIES".equals(family)) continue;
            addArtifact(artifacts, included, resource,
                    "AgentIdentity".equals(resource.kind()) ? "AZURE_IDENTITY" : family, snapshot);
            if (resource.parentId() != null) {
                AzureResource parent = allResources.get(resource.parentId().toLowerCase(Locale.ROOT));
                if (parent != null) {
                    addArtifact(artifacts, included, parent, resourceFamily(parent.type()), snapshot);
                    relationships.add(direct(parent.id(), resource.id(), relationship(family),
                            "Azure Resource Manager", "parentResourceId"));
                }
            }
        }

        if ("AZURE_BOT_IDENTITIES".equals(family)) {
            for (String resourceFamily : AzureAiManagementClient.AI_IDENTITY_FAMILIES) {
                for (AzureResource resource : snapshot.resources().getOrDefault(resourceFamily, List.of())) {
                    String principalId = text(resource.identity().path("principalId"));
                    if (principalId != null) {
                        addManagedIdentity(artifacts, relationships, included, resource, resourceFamily,
                                principalId, "identity.principalId", snapshot);
                    }
                    JsonNode userAssigned = resource.identity().path("userAssignedIdentities");
                    if (userAssigned.isObject()) {
                        var identities = userAssigned.fields();
                        while (identities.hasNext()) {
                            var entry = identities.next();
                            String assignedPrincipalId = text(entry.getValue().path("principalId"));
                            if (assignedPrincipalId != null) {
                                addManagedIdentity(artifacts, relationships, included, resource, resourceFamily,
                                        assignedPrincipalId, "identity.userAssignedIdentities.principalId", snapshot);
                            }
                        }
                    }
                }
            }
        }
        if ("AZURE_RBAC_GLOBAL".equals(family)) {
            for (AzureResource assignment : resources) {
                String principalId = text(assignment.properties().path("principalId"));
                if (principalId == null) continue;
                AzureResource identity = syntheticPrincipal(assignment, principalId);
                addArtifact(artifacts, included, identity, "AZURE_IDENTITY", snapshot);
                relationships.add(direct(identity.id(), assignment.id(), "HAS_ROLE_ASSIGNMENT",
                        "Azure Resource Manager", "properties.principalId"));
            }
        }
        if ("AZURE_RAI_POLICIES".equals(family)) {
            addRaiPolicyRelationships(artifacts, relationships, included, resources, snapshot);
        }
        if ("AZURE_SEARCH_INDEXERS".equals(family)) {
            addSearchIndexerRelationships(artifacts, relationships, included, resources, snapshot);
        }
        if ("AZURE_SEARCH_KNOWLEDGE_BASES".equals(family)) {
            addSearchKnowledgeBaseRelationships(artifacts, relationships, included, resources, snapshot);
        }
        if ("AZURE_SEARCH_KNOWLEDGE_SOURCES".equals(family)) {
            addSearchKnowledgeSourceRelationships(artifacts, relationships, included, resources, snapshot);
        }
        if ("AZURE_FOUNDRY_AGENT_ROUTES".equals(family)) {
            for (AzureResource route : resources) {
                AzureResource agent = snapshot.resources().getOrDefault("AZURE_FOUNDRY_AGENTS", List.of()).stream()
                        .filter(candidate -> candidate.id().equals(route.parentId())).findFirst().orElse(null);
                if (agent == null) continue;
                addArtifact(artifacts, included, agent, "AZURE_FOUNDRY_AGENTS", snapshot);
                relationships.add(direct(agent.id(), route.id(), "HAS_DEPLOYMENT", "Foundry ListAgents", "agent_endpoint"));
                for (AzureResource version : snapshot.resources().getOrDefault("AZURE_FOUNDRY_AGENT_VERSIONS", List.of())) {
                    if (!agent.id().equals(version.parentId())) continue;
                    addArtifact(artifacts, included, version, "AZURE_FOUNDRY_AGENT_VERSIONS", snapshot);
                    relationships.add(direct(version.id(), agent.id(), "VERSION_OF", "Foundry ListAgentVersions", "version"));
                }
                for (JsonNode target : route.properties().path("routedVersions")) {
                    relationships.add(direct(route.id(), agent.id() + "/versions/" + target.asText(),
                            "SERVES_VERSION", "Foundry ListAgents", "agent_endpoint.version_selector"));
                }
            }
        }
        if ("AZURE_FOUNDRY_AGENTS".equals(family)) {
            addFoundryVersionProjection(artifacts, relationships, included, resources, snapshot);
            addFoundryAgentModelRelationships(artifacts, relationships, included, resources, snapshot);
            addFoundryMcpRelationships(artifacts, relationships, included, resources, snapshot);
        }
        if ("AZURE_CLASSIC_FOUNDRY_AGENTS".equals(family)) {
            addClassicFoundryRelationships(artifacts, relationships, included, resources, snapshot);
        }
        if ("AZURE_STORAGE_ACCOUNTS".equals(family)) {
            addStorageAccountPiiLinkage(artifacts, relationships, included, resources, snapshot, connector, credential);
        }
        if ("AZURE_FABRIC_CAPACITIES".equals(family)) {
            addFabricDataStoreLinkage(artifacts, relationships, included, resources, snapshot);
        }

        if (failure == null) {
            return new ScopePayload(family, region, ScopeStatus.COMPLETE, artifacts, relationships, List.of());
        }
        ScopeStatus status = "UNSUPPORTED_API_VERSION".equals(failure.code())
                ? ScopeStatus.UNSUPPORTED_API
                : failure.retryable() ? ScopeStatus.ERROR : ScopeStatus.PARTIAL;
        return new ScopePayload(family, region, status, artifacts, relationships, List.of(
                diagnostic(failure.code(), failure.message(), failure.retryable(), family)));
    }

    private void addArtifact(
            List<ArtifactObservation> artifacts,
            Set<String> included,
            AzureResource resource,
            String family,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        if (resource == null || resource.id() == null || !included.add(resource.id())) {
            return;
        }
        artifacts.add(new ArtifactObservation(
                resource.id(),
                artifactType(family),
                nativeKind(family),
                resource.name() == null ? resource.id() : resource.name(),
                attributes(resource, family, snapshot)));
    }

    private void addArtifact(
            List<ArtifactObservation> artifacts,
            Set<String> included,
            AzureResource resource,
            String family,
            AzureAiManagementClient.DiscoverySnapshot snapshot,
            AzurePurviewClassificationClient.PiiLookupResult pii
    ) {
        if (resource == null || resource.id() == null || !included.add(resource.id())) {
            return;
        }
        artifacts.add(new ArtifactObservation(
                resource.id(),
                artifactType(family),
                nativeKind(family),
                resource.name() == null ? resource.id() : resource.name(),
                attributes(resource, family, snapshot),
                pii.status(), pii.source(), pii.infoTypes(), pii.findingCount(), pii.lastScannedAt()));
    }

    /**
     * Links AI artifacts to the Storage Accounts they read from and attaches read-only Purview
     * classification results. Only two known reference shapes are resolved — the Azure AI Search
     * data-source managed-identity connection string, and Foundry project blob/data-lake
     * connections — both control-plane definition reads. A key/secret-based Search connection
     * string is deliberately left unresolved rather than parsed.
     */
    private void addStorageAccountPiiLinkage(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            List<AzureResource> storageAccountsInRegion,
            AzureAiManagementClient.DiscoverySnapshot snapshot,
            ConnectorSecret connector,
            TokenCredential credential
    ) {
        if (storageAccountsInRegion.isEmpty()) return;
        Map<String, AzureResource> storageById = new LinkedHashMap<>();
        for (AzureResource account : storageAccountsInRegion) {
            storageById.put(account.id().toLowerCase(Locale.ROOT), account);
        }
        Map<String, AzurePurviewClassificationClient.PiiLookupResult> piiByAccountId = new LinkedHashMap<>();

        for (AzureResource dataSource : snapshot.resources().getOrDefault("AZURE_SEARCH_DATA_SOURCES", List.of())) {
            String storageAccountId = managedIdentityStorageAccountId(
                    text(dataSource.properties().path("credentials").path("connectionString")));
            linkStorageAccount(artifacts, relationships, included, storageById, storageAccountId,
                    dataSource, "AZURE_SEARCH_DATA_SOURCES", "Azure AI Search definition API",
                    "credentials.connectionString", snapshot, connector, credential, piiByAccountId);
        }

        for (AzureResource knowledgeSource : snapshot.resources().getOrDefault("AZURE_SEARCH_KNOWLEDGE_SOURCES", List.of())) {
            for (String storageAccountId : stableAzureResourceIds(knowledgeSource.properties())) {
                linkStorageAccount(artifacts, relationships, included, storageById, storageAccountId,
                        knowledgeSource, "AZURE_SEARCH_KNOWLEDGE_SOURCES", "Azure AI Search knowledge source API",
                        "stable resourceId reference", snapshot, connector, credential, piiByAccountId);
            }
        }

        for (AzureResource connection : snapshot.resources().getOrDefault("AZURE_FOUNDRY_CONNECTIONS", List.of())) {
            String category = text(connection.properties().path("category"));
            if (category == null || !Set.of("azureblob", "azuredatalakegen2", "azurestorageaccount")
                    .contains(category.toLowerCase(Locale.ROOT))) {
                continue;
            }
            String storageAccountId = text(connection.properties().path("metadata").path("ResourceId"));
            linkStorageAccount(artifacts, relationships, included, storageById, storageAccountId,
                    connection, "AZURE_FOUNDRY_CONNECTIONS", "Azure AI Foundry project connections API",
                    "properties.metadata.ResourceId", snapshot, connector, credential, piiByAccountId);
        }

        for (AzureResource workspace : snapshot.resources().getOrDefault("AZURE_ML_WORKSPACES", List.of())) {
            linkStorageAccount(artifacts, relationships, included, storageById,
                    text(workspace.properties().path("storageAccount")), workspace, "AZURE_ML_WORKSPACES",
                    "Azure Resource Manager", "properties.storageAccount", snapshot, connector, credential, piiByAccountId);
        }
    }

    /** Fabric capacity IDs can back OneLake sources. They are retained only when directly named by a source definition. */
    private void addFabricDataStoreLinkage(
            List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships, Set<String> included,
            List<AzureResource> capacities, AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        Map<String, AzureResource> byId = new LinkedHashMap<>();
        for (AzureResource capacity : capacities) if (hasText(capacity.id())) byId.put(capacity.id().toLowerCase(Locale.ROOT), capacity);
        for (AzureResource source : snapshot.resources().getOrDefault("AZURE_SEARCH_KNOWLEDGE_SOURCES", List.of())) {
            for (String resourceId : stableAzureResourceIds(source.properties())) {
                AzureResource capacity = byId.get(resourceId.toLowerCase(Locale.ROOT));
                if (capacity == null) continue;
                if (included.add(capacity.id())) {
                    artifacts.add(new ArtifactObservation(capacity.id(), "DATA_STORE", "AZURE_FABRIC_CAPACITIES",
                            capacity.name() == null ? capacity.id() : capacity.name(), Map.of("storeType", "ONELAKE"),
                            "NOT_SCANNED", null, List.of(), 0, null));
                }
                addArtifact(artifacts, included, source, "AZURE_SEARCH_KNOWLEDGE_SOURCES", snapshot);
                relationships.add(direct(source.id(), capacity.id(), "BACKED_BY_DATA_STORE",
                        "Azure AI Search knowledge source API", "stable resourceId reference"));
            }
        }
    }

    private void linkStorageAccount(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            Map<String, AzureResource> storageById,
            String storageAccountId,
            AzureResource source,
            String sourceFamily,
            String sourceApi,
            String field,
            AzureAiManagementClient.DiscoverySnapshot snapshot,
            ConnectorSecret connector,
            TokenCredential credential,
            Map<String, AzurePurviewClassificationClient.PiiLookupResult> piiByAccountId
    ) {
        if (storageAccountId == null) return;
        AzureResource account = storageById.get(storageAccountId.toLowerCase(Locale.ROOT));
        if (account == null) return;
        var pii = piiByAccountId.computeIfAbsent(account.id().toLowerCase(Locale.ROOT), ignored -> purviewPiiEnabled
                ? purview.lookup(credential, connector.purviewAccountName(), account.name())
                : new AzurePurviewClassificationClient.PiiLookupResult("NOT_SCANNED", null, List.of(), 0, null));
        addDataStoreArtifact(artifacts, included, account, pii);
        addArtifact(artifacts, included, source, sourceFamily, snapshot);
        relationships.add(direct(source.id(), account.id(), "BACKED_BY_DATA_STORE", sourceApi, field));
    }

    private void addDataStoreArtifact(List<ArtifactObservation> artifacts, Set<String> included,
                                      AzureResource account, AzurePurviewClassificationClient.PiiLookupResult pii) {
        if (account == null || account.id() == null || !included.add(account.id())) return;
        artifacts.add(new ArtifactObservation(account.id(), "DATA_STORE", "AZURE_STORAGE_ACCOUNTS",
                account.name() == null ? account.id() : account.name(), storageSettings(account),
                pii.status(), pii.source(), pii.infoTypes(), pii.findingCount(), pii.lastScannedAt()));
    }

    /**
     * A setting that was not read is null, not left out: a partial scan merges with the last one, and null clears
     * the value stored before. Azure documents what an empty value means for the last two only. */
    static Map<String, Object> storageSettings(AzureResource account) {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("storeType", "AZURE_STORAGE");
        JsonNode properties = account.properties();
        for (String key : List.of("storagePublicBlobAccess", "storageSharedKeyAccess", "storagePrivateNetworkBoundary",
                "storageSecureTransferTlsBaseline", "storageCustomerManagedKey")) {
            values.put(key, null);
        }
        if (!wasRead(account)) return values;
        JsonNode publicBlobs = properties.path("allowBlobPublicAccess");
        if (publicBlobs.isBoolean()) values.put("storagePublicBlobAccess", publicBlobs.asBoolean());
        values.put("storageSharedKeyAccess", properties.path("allowSharedKeyAccess").asBoolean(true));
        String publicNetwork = text(properties.path("publicNetworkAccess"));
        String defaultAction = text(properties.path("networkAcls").path("defaultAction"));
        if (publicNetwork != null && !"Enabled".equalsIgnoreCase(publicNetwork)) {
            values.put("storagePrivateNetworkBoundary", true);
        } else if (defaultAction != null) {
            values.put("storagePrivateNetworkBoundary", "Deny".equalsIgnoreCase(defaultAction));
        }
        values.put("storageSecureTransferTlsBaseline", secureTransport(properties));
        String keySource = text(properties.path("encryption").path("keySource"));
        if (keySource != null) values.put("storageCustomerManagedKey", "Microsoft.Keyvault".equalsIgnoreCase(keySource));
        return values;
    }

    /**
     * False when the account accepts plain HTTP or TLS older than 1.2; true when it requires HTTPS with TLS 1.2 or
     * later; null when a needed setting was not returned.
     */
    static Boolean secureTransport(JsonNode properties) {
        JsonNode https = properties.path("supportsHttpsTrafficOnly");
        String tls = text(properties.path("minimumTlsVersion"));
        if (https.isBoolean() && !https.asBoolean()) return false;
        if (tls != null && Set.of("TLS1_0", "TLS1_1").contains(tls.toUpperCase(Locale.ROOT))) return false;
        if (!https.isBoolean() || tls == null) return null;
        return Set.of("TLS1_2", "TLS1_3").contains(tls.toUpperCase(Locale.ROOT)) ? Boolean.TRUE : null;
    }

    /**
     * Whether a Search service requires keys of your own: enforcement on and every object compliant. Off, or on with
     * an object that is not, is false. Null when the setting was not returned.
     */
    static Boolean searchCustomerManagedKey(JsonNode properties) {
        JsonNode cmk = properties.path("encryptionWithCmk");
        String enforcement = text(cmk.path("enforcement"));
        if (enforcement == null) return null;
        if (!"Enabled".equalsIgnoreCase(enforcement)) return false;
        String compliance = text(cmk.path("encryptionComplianceStatus"));
        return compliance == null ? null : "Compliant".equalsIgnoreCase(compliance);
    }

    /** True when the Search service has an approved outbound shared private link; null when the list was not returned. */
    static Boolean sharedPrivateLink(JsonNode properties) {
        JsonNode links = properties.path("sharedPrivateLinkResources");
        if (!links.isArray()) return null;
        for (JsonNode link : links) {
            if ("Approved".equalsIgnoreCase(link.path("properties").path("status").asText())) return true;
        }
        return false;
    }

    /**
     * True when an enabled indexer reads a kind of database the service has no approved shared private link to. Null when
     * the data sources, indexers or links behind the answer were not read. Azure hides which server a data source uses,
     * so links are compared by kind. Storage is left out: in the service's own region it needs no link.
     */
    static Boolean databaseWithoutPrivateLink(AzureResource service, AzureAiManagementClient.DiscoverySnapshot snapshot) {
        if (!wasRead(service)) return null;
        boolean unknown = snapshot.failures().containsKey("AZURE_SEARCH_DATA_SOURCES")
                || snapshot.failures().containsKey("AZURE_SEARCH_INDEXERS");
        Set<String> indexed = new LinkedHashSet<>();
        for (AzureResource indexer : snapshot.resources().getOrDefault("AZURE_SEARCH_INDEXERS", List.of())) {
            String source = text(indexer.properties().path("dataSourceName"));
            if (service.id().equalsIgnoreCase(indexer.parentId()) && source != null
                    && !indexer.properties().path("disabled").asBoolean(false)) indexed.add(source.toLowerCase(Locale.ROOT));
        }
        for (AzureResource source : snapshot.resources().getOrDefault("AZURE_SEARCH_DATA_SOURCES", List.of())) {
            if (!service.id().equalsIgnoreCase(source.parentId()) || source.name() == null
                    || !indexed.contains(source.name().toLowerCase(Locale.ROOT))) continue;
            String type = text(source.properties().path("type"));
            String provider = type == null ? null : SEARCH_DATABASE_PROVIDERS.get(type.toLowerCase(Locale.ROOT));
            if (type != null && provider == null) continue;
            Boolean linked = provider == null ? null : approvedLinkTo(service.properties(), provider);
            if (Boolean.FALSE.equals(linked)) return true;
            unknown |= linked == null;
        }
        return unknown ? null : Boolean.FALSE;
    }

    /** Whether an approved shared private link goes to a resource of this provider; null when that cannot be told. */
    private static Boolean approvedLinkTo(JsonNode properties, String provider) {
        JsonNode links = properties.path("sharedPrivateLinkResources");
        if (!links.isArray()) return null;
        boolean unknown = false;
        for (JsonNode link : links) {
            if (!"Approved".equalsIgnoreCase(link.path("properties").path("status").asText())) continue;
            String target = text(link.path("properties").path("privateLinkResourceId"));
            if (target == null) unknown = true;
            else if (target.toLowerCase(Locale.ROOT).contains("/providers/" + provider + "/")) return true;
        }
        return unknown ? null : Boolean.FALSE;
    }

    /** A workspace's managed network isolation mode, or null when the workspace did not return one. */
    static String isolationMode(JsonNode properties) {
        return text(properties.path("managedNetwork").path("isolationMode"));
    }

    /**
     * Whether an online deployment can reach only approved destinations. The workspace's managed network decides
     * when it has one (approved outbound only: restricted; internet outbound: open); otherwise the deployment's own
     * egressPublicNetworkAccess does. Null for a deployment that reports neither (for example Kubernetes).
     */
    static Boolean egressRestricted(JsonNode deployment, String workspaceIsolation) {
        if ("AllowOnlyApprovedOutbound".equalsIgnoreCase(workspaceIsolation)) return true;
        if ("AllowInternetOutbound".equalsIgnoreCase(workspaceIsolation)) return false;
        String egress = text(deployment.path("egressPublicNetworkAccess"));
        if ("Disabled".equalsIgnoreCase(egress)) return true;
        if ("Enabled".equalsIgnoreCase(egress) && "Disabled".equalsIgnoreCase(workspaceIsolation)) return false;
        return null;
    }

    /** True when an ML online endpoint sends some traffic to at least one deployment. */
    static boolean routesTraffic(JsonNode traffic) {
        if (!traffic.isObject()) return false;
        var weights = traffic.elements();
        while (weights.hasNext()) {
            if (weights.next().asDouble(0) > 0) return true;
        }
        return false;
    }

    /** The subscription listing has no settings, so a resource whose own read was denied has none here. */
    private static boolean wasRead(AzureResource resource) {
        return resource.properties().isObject() && !resource.properties().isEmpty();
    }

    /** True when any internet address can reach the resource. Null when a needed setting was not returned. */
    static Boolean openToInternet(AzureResource resource, String family) {
        if (!wasRead(resource)) return null;
        JsonNode properties = resource.properties();
        String publicNetwork = text(properties.path("publicNetworkAccess"));
        if (publicNetwork == null) return null;
        if (!"Enabled".equalsIgnoreCase(publicNetwork)) return false;
        if ("AZURE_SEARCH_SERVICES".equals(family)) {
            JsonNode rules = properties.path("networkRuleSet").path("ipRules");
            return rules.isArray() ? Boolean.valueOf(rules.isEmpty()) : null;
        }
        if (properties.path("ipAllowlist").isArray() && !properties.path("ipAllowlist").isEmpty()) return false;
        String defaultAction = text(properties.path("networkAcls").path("defaultAction"));
        return defaultAction == null || "Allow".equalsIgnoreCase(defaultAction);
    }

    /**
     * Azure never returns a data source's login. A named identity proves an identity login; a service with no
     * identity of its own leaves only a key or password. Anything else is unknown.
     */
    private static Boolean usesKeyLogin(AzureResource source, AzureAiManagementClient.DiscoverySnapshot snapshot) {
        JsonNode identity = source.properties().path("identity");
        if (identity.isObject() && !identity.isEmpty()) {
            return identity.path("@odata.type").asText("").endsWith("DataNoneIdentity") ? null : Boolean.FALSE;
        }
        return snapshot.resources().getOrDefault("AZURE_SEARCH_SERVICES", List.of()).stream()
                .filter(service -> service.id().equalsIgnoreCase(source.parentId()) && wasRead(service)).findFirst()
                .filter(service -> { String type = text(service.identity().path("type"));
                    return type == null || "None".equalsIgnoreCase(type); })
                .map(service -> Boolean.TRUE).orElse(null);
    }

    /** Only accepts an exact ARM resource ID, including the managed-identity `ResourceId=` form. */
    static List<String> stableAzureResourceIds(JsonNode root) {
        List<String> ids = new ArrayList<>();
        collectStableAzureResourceIds(root, ids);
        return ids.stream().distinct().toList();
    }

    private static void collectStableAzureResourceIds(JsonNode node, List<String> ids) {
        if (node == null || node.isMissingNode() || node.isNull()) return;
        if (node.isObject()) {
            node.fields().forEachRemaining(entry -> {
                String key = entry.getKey().toLowerCase(Locale.ROOT);
                JsonNode value = entry.getValue();
                if ((key.equals("resourceid") || key.equals("resource_id")) && value.isTextual()
                        && isStableAzureResourceId(value.asText())) ids.add(value.asText());
                else if (key.equals("connectionstring") && value.isTextual()) {
                    String resourceId = managedIdentityStorageAccountId(value.asText());
                    if (isStableAzureResourceId(resourceId)) ids.add(resourceId);
                }
                else collectStableAzureResourceIds(value, ids);
            });
        } else if (node.isArray()) node.forEach(value -> collectStableAzureResourceIds(value, ids));
    }

    private static boolean isStableAzureResourceId(String value) {
        return value != null && value.matches("(?i)^/subscriptions/[0-9a-f-]{36}/resourcegroups/[^/]+/providers/microsoft\\.(storage|fabric)/.+$");
    }

    /**
     * Extracts the Storage Account resource ID from an Azure AI Search data-source connection
     * string, but only the managed-identity form (`ResourceId=/subscriptions/...;`). Any other
     * form (a key or SAS-based connection string) is left completely unparsed and unresolved —
     * that string may contain a secret and must never be logged, stored, or inspected further.
     */
    private static String managedIdentityStorageAccountId(String connectionString) {
        if (connectionString == null) return null;
        for (String part : connectionString.split(";")) {
            String trimmed = part.trim();
            if (trimmed.regionMatches(true, 0, "ResourceId=", 0, "ResourceId=".length())) {
                String resourceId = trimmed.substring("ResourceId=".length()).trim();
                return resourceId.isBlank() ? null : resourceId;
            }
        }
        return null;
    }

    private Map<String, Object> attributes(
            AzureResource resource,
            String family,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("originalArmId", nullToEmpty(resource.originalId()));
        values.put("resourceGroup", nullToEmpty(resource.resourceGroup()));
        values.put("azureResourceType", nullToEmpty(resource.type()));
        values.put("kind", nullToEmpty(resource.kind()));
        values.put("location", nullToEmpty(resource.location()));
        values.put("tags", resource.tags());
        values.put("provisioningState", nullToEmpty(text(resource.properties().path("provisioningState"))));
        values.put("identityType", nullToEmpty(text(resource.identity().path("type"))));
        if ("AZURE_IDENTITY".equals(family)) {
            values.put("principalId", resource.id().replaceFirst("^azure-identity:", ""));
            values.put("principalType", "AgentIdentity".equals(resource.kind())
                    ? "AgentIdentity" : nullToEmpty(resource.kind()));
            values.put("identityType", nullToEmpty(resource.kind()));
            String principal = resource.id().replaceFirst("^azure-identity:", "").toLowerCase(Locale.ROOT);
            if (snapshot.roles().access().containsKey(principal)) {
                values.put("aiRuntimeRole", true);
                var access = snapshot.roles().access().get(principal);
                values.put("canElevateAccess", access == null ? null : access.canElevate());
                values.put("highImpactWildcardPermission", access == null ? null : access.broadCustomRole());
                values.put("privilegedRoleScopes", access == null ? null : access.privilegedScopes());
                values.put("privilegedRoleScopesComplete", access == null ? null : access.scopesComplete());
            }
            if (resource.properties().has("accountEnabled")) {
                values.put("accountEnabled", resource.properties().path("accountEnabled").asBoolean());
            }
        }

        if ("AZURE_FOUNDRY_AGENT_ROUTES".equals(family)) {
            for (String field : List.of("status", "routedVersions", "deploymentEvidenceReason")) {
                JsonNode value = resource.properties().path(field);
                if (!value.isMissingNode()) values.put(field, objectMapper.convertValue(value, Object.class));
            }
        }
        if ("AZURE_AI_ACCOUNTS".equals(family) || "AZURE_SEARCH_SERVICES".equals(family)
                || "AZURE_ML_WORKSPACES".equals(family)) {
            String publicAccess = text(resource.properties().path("publicNetworkAccess"));
            String defaultAction = text(resource.properties().path("networkAcls").path("defaultAction"));
            int privateEndpoints = size(resource.properties().path("privateEndpointConnections"));
            boolean unrestricted = "Enabled".equalsIgnoreCase(publicAccess)
                    && (defaultAction == null || "Allow".equalsIgnoreCase(defaultAction))
                    && privateEndpoints == 0;
            values.put("publicNetworkAccess", nullToEmpty(publicAccess));
            values.put("networkDefaultAction", nullToEmpty(defaultAction));
            values.put("privateEndpointCount", privateEndpoints);
            values.put("publicNetworkUnrestricted", unrestricted);
            values.put("effectivePublicNetworkExposure", openToInternet(resource, family));
            JsonNode connections = resource.properties().path("privateEndpointConnections");
            values.put("privateEndpointApproved", null);
            if (wasRead(resource) && connections.isArray()) {
                boolean approved = false;
                for (JsonNode connection : connections) {
                    JsonNode state = connection.path("properties").path("privateLinkServiceConnectionState");
                    approved |= "Approved".equalsIgnoreCase(state.path("status").asText());
                }
                values.put("privateEndpointApproved", approved);
            }
        }
        if ("AZURE_SEARCH_DATA_SOURCES".equals(family)) {
            values.put("dataSourceKeyLogin", usesKeyLogin(resource, snapshot));
        }
        if ("AZURE_AI_ACCOUNTS".equals(family)) {
            boolean disableLocalAuth = resource.properties().path("disableLocalAuth").asBoolean(false);
            values.put("disableLocalAuth", disableLocalAuth);
            values.put("localAuthEnabled", wasRead(resource) ? !disableLocalAuth : null);
            values.put("customerManagedKey", wasRead(resource) ? "Microsoft.KeyVault".equalsIgnoreCase(
                    text(resource.properties().path("encryption").path("keySource"))) : null);
            values.put("diagnosticLoggingEnabled", diagnosticLoggingEnabled(resource.id(), snapshot));
        }
        if ("AZURE_FOUNDRY_DEPLOYMENTS".equals(family)) {
            values.put("modelName", nullToEmpty(text(resource.properties().path("model").path("name"))));
            values.put("modelVersion", nullToEmpty(text(resource.properties().path("model").path("version"))));
            values.put("scaleType", nullToEmpty(text(resource.properties().path("scaleSettings").path("scaleType"))));
            values.put("capacity", resource.sku().path("capacity").asInt(0));
            values.put("raiPolicyName", wasRead(resource)
                    ? nullToEmpty(text(resource.properties().path("raiPolicyName"))) : null);
            values.put("versionUpgradeOption", nullToEmpty(text(resource.properties().path("versionUpgradeOption"))));
            values.put("modelFormat", nullToEmpty(text(resource.properties().path("model").path("format"))));
            values.put("modelPublisher", nullToEmpty(text(resource.properties().path("model").path("publisher"))));
        }
        if ("AZURE_ML_MODELS".equals(family)) {
            values.put("modelType", nullToEmpty(text(resource.properties().path("modelType"))));
            values.put("jobName", nullToEmpty(text(resource.properties().path("jobName"))));
            values.put("datastoreId", nullToEmpty(text(resource.properties().path("datastoreId"))));
            values.put("description", nullToEmpty(text(resource.properties().path("description"))));
        }
        if ("AZURE_RAI_POLICIES".equals(family)) {
            AzureRaiPolicyAnalyzer.Analysis analysis = raiPolicyAnalyzer.analyze(resource.properties());
            values.put("raiPolicyMode", nullToEmpty(text(resource.properties().path("mode"))));
            values.put("raiBasePolicyName", nullToEmpty(text(resource.properties().path("basePolicyName"))));
            values.put("raiFilterCount", resource.properties().path("contentFilters").isArray() ? analysis.filterCount() : null);
            values.put("raiNonBlockingFilterCount", analysis.nonBlockingFilterCount());
            values.put("raiCustomBlocklistCount", size(resource.properties().path("customBlocklists")));
            values.put("raiFilterEvidenceComplete", analysis.nonBlockingFilterObserved().isPresent());
            analysis.nonBlockingFilterObserved()
                    .ifPresent(value -> values.put("raiNonBlockingFilterObserved", value));
        }
        if ("AZURE_FOUNDRY_AGENTS".equals(family) || "AZURE_CLASSIC_FOUNDRY_AGENTS".equals(family)) {
            values.put("modelDeployment", nullToEmpty(text(resource.properties().path("modelDeploymentName"))));
            // Only a definition that names a model was read in full, so only that one can show the tool is absent.
            values.put("codeInterpreterEnabled", hasTool(resource.properties(), "code_interpreter") ? Boolean.TRUE
                    : text(resource.properties().path("modelDeploymentName")) == null ? null : Boolean.FALSE);
        }
        if ("AZURE_FOUNDRY_AGENT_TOOLS".equals(family) || "AZURE_CLASSIC_FOUNDRY_AGENT_TOOLS".equals(family)) {
            values.put("toolType", nullToEmpty(text(resource.properties().path("type"))));
            copyDigestMetadata(values, resource.properties(), "toolDefinitionDigest");
        }
        if ("AZURE_ML_ENDPOINTS".equals(family)) {
            String authMode = text(resource.properties().path("authMode"));
            values.put("authMode", nullToEmpty(authMode));
            values.put("mlLocalAuthEnabled", authMode == null ? null : "key".equalsIgnoreCase(authMode));
            values.put("traffic", toMap(resource.properties().path("traffic")));
            // The traffic map is keyed by deployment name, which storage does not keep, so its meaning is kept here.
            values.put("routesTraffic", wasRead(resource) ? routesTraffic(resource.properties().path("traffic")) : null);
        }
        if ("AZURE_ML_WORKSPACES".equals(family)) {
            String isolation = wasRead(resource) ? isolationMode(resource.properties()) : null;
            values.put("azureMlManagedNetworkEnabled", isolation == null ? null : !"Disabled".equalsIgnoreCase(isolation));
        }
        if ("AZURE_ML_DEPLOYMENTS".equals(family)) {
            values.put("azureMlOutboundEgressRestricted", wasRead(resource)
                    ? egressRestricted(resource.properties(), workspaceIsolation(resource, snapshot)) : null);
            values.put("instanceType", nullToEmpty(text(resource.properties().path("instanceType"))));
            values.put("model", nullToEmpty(text(resource.properties().path("model"))));
            values.put("endpointComputeType",
                    nullToEmpty(text(resource.properties().path("endpointComputeType"))));
        }
        if ("AZURE_ML_JOBS".equals(family) || "AZURE_ML_PIPELINES".equals(family)) {
            values.put("jobType", nullToEmpty(text(resource.properties().path("jobType"))));
            values.put("status", nullToEmpty(text(resource.properties().path("status"))));
            values.put("experimentName", nullToEmpty(text(resource.properties().path("experimentName"))));
        }
        if ("AZURE_SEARCH_SERVICES".equals(family)) {
            boolean disableLocalAuth = resource.properties().path("disableLocalAuth").asBoolean(false);
            values.put("disableLocalAuth", disableLocalAuth);
            values.put("searchLocalAuthEnabled", wasRead(resource) ? !disableLocalAuth : null);
            values.put("encryptionCustomerManagedKey", wasRead(resource) ? searchCustomerManagedKey(resource.properties()) : null);
            values.put("outboundSharedPrivateLinkConfigured", wasRead(resource) ? sharedPrivateLink(resource.properties()) : null);
            values.put("searchDatabaseWithoutPrivateLink",
                    searchDataPlaneEnabled ? databaseWithoutPrivateLink(resource, snapshot) : null);
        }
        if ("AZURE_BOT_SERVICES".equals(family)) {
            String appType = text(resource.properties().path("msaAppType"));
            boolean managedIdentity = text(resource.identity().path("type")) != null;
            values.put("msaAppType", nullToEmpty(appType));
            values.put("managedIdentityAssigned", managedIdentity);
            values.put("botPasswordAuthWithoutManagedIdentity",
                    appType != null && !"UserAssignedMSI".equalsIgnoreCase(appType) && !managedIdentity);
            // A bot that runs as a managed identity names it in its settings, not in the identity block.
            values.put("botManagedIdentityConfigured", null);
            if (appType != null) {
                String identityType = text(resource.identity().path("type"));
                values.put("botManagedIdentityConfigured", "UserAssignedMSI".equalsIgnoreCase(appType)
                        || identityType != null && !"None".equalsIgnoreCase(identityType));
            }
        }
        if ("AZURE_BOT_CHANNELS".equals(family)) {
            // The channel type is the channelName discriminator (for example DirectLineChannel). The resource's kind
            // describes the bot, not the channel, so it is never used instead; an unread name is left out.
            values.put("channelName", text(resource.properties().path("channelName")));
        }
        if ("AZURE_DIAGNOSTIC_SETTINGS".equals(family)) {
            boolean logsEnabled = false;
            JsonNode logs = resource.properties().path("logs");
            if (logs.isArray()) {
                for (JsonNode log : logs) {
                    logsEnabled |= log.path("enabled").asBoolean(false);
                }
            }
            values.put("diagnosticLoggingEnabled", logsEnabled);
            values.put("hasDestination", wasRead(resource) ? hasLogDestination(resource) : null);
        }
        if ("AZURE_RBAC_GLOBAL".equals(family)) {
            values.put("principalId", nullToEmpty(text(resource.properties().path("principalId"))));
            values.put("principalType", nullToEmpty(text(resource.properties().path("principalType"))));
            values.put("roleDefinitionId", nullToEmpty(text(resource.properties().path("roleDefinitionId"))));
            values.put("assignmentScope", nullToEmpty(text(resource.properties().path("scope"))));
            values.put("conditionVersion", nullToEmpty(text(resource.properties().path("conditionVersion"))));
            String scope = nullToEmpty(text(resource.properties().path("scope"))).toLowerCase(Locale.ROOT);
            boolean onAiResource = AI_RESOURCE_FAMILIES.stream()
                    .flatMap(type -> snapshot.resources().getOrDefault(type, List.of()).stream())
                    .map(AzureResource::id)
                    .anyMatch(id -> id != null && (scope.equals(id) || scope.startsWith(id + "/")));
            if (onAiResource) {
                values.put("aiResourceAssignment", true);
                values.put("privilegedRole", AzureRoleReachAnalyzer.privileged(
                        text(resource.properties().path("roleDefinitionId")), snapshot.roles().definitions()));
            }
        }
        return values;
    }

    /** The isolation mode of the workspace that holds an online deployment (deployment, endpoint, workspace). */
    private static String workspaceIsolation(AzureResource deployment, AzureAiManagementClient.DiscoverySnapshot snapshot) {
        String endpointId = deployment.parentId();
        if (endpointId == null) return null;
        String workspaceId = snapshot.resources().getOrDefault("AZURE_ML_ENDPOINTS", List.of()).stream()
                .filter(endpoint -> endpointId.equalsIgnoreCase(endpoint.id())).map(AzureResource::parentId)
                .filter(java.util.Objects::nonNull).findFirst().orElse(null);
        if (workspaceId == null) return null;
        return snapshot.resources().getOrDefault("AZURE_ML_WORKSPACES", List.of()).stream()
                .filter(workspace -> workspaceId.equalsIgnoreCase(workspace.id()) && wasRead(workspace))
                .map(workspace -> isolationMode(workspace.properties())).filter(java.util.Objects::nonNull)
                .findFirst().orElse(null);
    }

    private static void copyDigestMetadata(Map<String, Object> values, JsonNode properties, String field) {
        String digest = text(properties.path(field));
        if (digest == null) return;
        values.put(field, digest);
        values.put("digestAlgorithm", text(properties.path("digestAlgorithm")));
        values.put("digestKeyVersion", text(properties.path("digestKeyVersion")));
    }

    private static boolean hasLogDestination(AzureResource setting) {
        return java.util.stream.Stream.of("workspaceId", "storageAccountId", "eventHubAuthorizationRuleId", "marketplacePartnerId")
                .anyMatch(field -> text(setting.properties().path(field)) != null);
    }

    /** Null when the log settings were not asked for, or could not all be read and none of those read is on. */
    private Boolean diagnosticLoggingEnabled(
            String resourceId,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        if (resourceId == null) return null;
        boolean on = snapshot.resources().getOrDefault("AZURE_DIAGNOSTIC_SETTINGS", List.of()).stream()
                .filter(setting -> resourceId.equalsIgnoreCase(setting.parentId()))
                .anyMatch(setting -> {
                    boolean enabled = false;
                    JsonNode logs = setting.properties().path("logs");
                    if (logs.isArray()) {
                        for (JsonNode log : logs) {
                            enabled |= log.path("enabled").asBoolean(false);
                        }
                    }
                    return enabled && hasLogDestination(setting);
                });
        if (on) return true;
        return snapshot.settingsRead() && !snapshot.failures().containsKey("AZURE_DIAGNOSTIC_SETTINGS") ? Boolean.FALSE : null;
    }

    private List<AzureResource> agentTools(List<AzureResource> agents) {
        List<AzureResource> tools = new ArrayList<>();
        for (AzureResource agent : agents) {
            JsonNode definitions = agent.properties().path("tools");
            if (!definitions.isArray()) continue;
            int index = 0;
            for (JsonNode tool : definitions) {
                String type = nullToEmpty(text(tool.path("type")));
                String digest = text(tool.path("toolDefinitionDigest"));
                String discriminator = digest == null || digest.isBlank()
                        ? Integer.toString(index)
                        : digest.substring(0, Math.min(24, digest.length()));
                String id = agent.id() + "/tools/" + type.toLowerCase(Locale.ROOT) + "-" + discriminator;
                index++;
                tools.add(new AzureResource(
                        id,
                        id,
                        type.isBlank() ? "Agent tool" : type,
                        "Microsoft.Foundry/projects/agents/tools",
                        "FoundryAgentTool",
                        agent.location(),
                        agent.subscriptionId(),
                        agent.resourceGroup(),
                        objectMapper.createObjectNode(),
                        tool,
                        objectMapper.createObjectNode(),
                        Map.of(),
                        agent.id()));
            }
        }
        return tools;
    }

    private void addFoundryAgentModelRelationships(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            List<AzureResource> agents,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        List<AzureResource> deployments = snapshot.resources().getOrDefault("AZURE_FOUNDRY_DEPLOYMENTS", List.of());
        List<AzureResource> historical = snapshot.resources().getOrDefault("AZURE_FOUNDRY_AGENT_VERSIONS", List.of());
        if (!historical.isEmpty()) {
            for (AzureResource versionResource : historical) {
                AzureResource agent = agents.stream().filter(candidate -> candidate.id().equals(versionResource.parentId())).findFirst().orElse(null);
                if (agent == null) continue;
                addArtifact(artifacts, included, versionResource, "AZURE_FOUNDRY_AGENT_VERSIONS", snapshot);
                relationships.add(direct(versionResource.id(), agent.id(), "VERSION_OF", "Azure Foundry Agents API", "versions"));
                String version = text(versionResource.properties().path("agentVersion"));
                boolean activeVersion = version != null
                        && version.equals(text(agent.properties().path("agentVersion")));
                if (activeVersion) {
                    relationships.add(direct(agent.id(), versionResource.id(), "ACTIVE_VERSION", "Azure Foundry Agents API", "versions.latest"));
                }
                String model = text(versionResource.properties().path("modelDeploymentName"));
                if (model != null) deployments.stream().filter(deployment -> model.equalsIgnoreCase(deployment.name())).findFirst()
                        .ifPresent(deployment -> {
                            relationships.add(direct(versionResource.id(), deployment.id(), "USES_MODEL", "Azure Foundry Agents API", "definition.model"));
                            if (activeVersion) relationships.add(direct(agent.id(), deployment.id(), "USES_MODEL",
                                    "Azure Foundry Agents API", "versions.latest.definition.model"));
                        });
                String promptDigest = text(versionResource.properties().path("promptDigest"));
                if (promptDigest != null) {
                    String promptId = versionResource.id() + "/prompts/instructions";
                    artifacts.add(new ArtifactObservation(promptId, "AI_PROMPT", "AZURE_FOUNDRY_PROMPT", "Prompt", Map.of(
                            "promptDigest", promptDigest, "digestAlgorithm", text(versionResource.properties().path("digestAlgorithm")),
                            "digestKeyVersion", text(versionResource.properties().path("digestKeyVersion")))));
                    relationships.add(direct(versionResource.id(), promptId, "USES_PROMPT", "Azure Foundry Agents API", "definition.instructions"));
                }
                for (AzureResource tool : agentTools(List.of(versionResource))) {
                    addArtifact(artifacts, included, tool, "AZURE_FOUNDRY_AGENT_TOOLS", snapshot);
                    relationships.add(direct(versionResource.id(), tool.id(), "USES_TOOL", "Azure Foundry Agents API", "definition.tools"));
                    if (activeVersion) relationships.add(direct(agent.id(), tool.id(), "USES_TOOL",
                            "Azure Foundry Agents API", "versions.latest.definition.tools"));
                }
            }
            return;
        }
        for (AzureResource agent : agents) {
            String model = text(agent.properties().path("modelDeploymentName"));
            if (model == null) continue;
            deployments.stream().filter(deployment -> model.equalsIgnoreCase(deployment.name())).findFirst()
                    .ifPresent(deployment -> {
                        addArtifact(artifacts, included, deployment, "AZURE_FOUNDRY_DEPLOYMENTS", snapshot);
                        relationships.add(direct(agent.id(), deployment.id(), "USES_MODEL",
                                "Azure Foundry Agents API", "definition.model"));
                    });
        }
    }

    /** Projects the current Classic Assistant definition while retaining an explicit history gap. */
    private void addClassicFoundryRelationships(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            List<AzureResource> agents,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        List<AzureResource> versions = snapshot.resources()
                .getOrDefault("AZURE_CLASSIC_FOUNDRY_AGENT_VERSIONS", List.of());
        List<AzureResource> deployments = snapshot.resources()
                .getOrDefault("AZURE_FOUNDRY_DEPLOYMENTS", List.of());
        for (AzureResource version : versions) {
            AzureResource agent = agents.stream()
                    .filter(candidate -> candidate.id().equals(version.parentId()))
                    .findFirst().orElse(null);
            if (agent == null) continue;
            addArtifact(artifacts, included, version, "AZURE_CLASSIC_FOUNDRY_AGENT_VERSIONS", snapshot);
            relationships.add(direct(version.id(), agent.id(), "VERSION_OF", "Classic Foundry Assistants API", "current definition"));
            relationships.add(direct(agent.id(), version.id(), "ACTIVE_VERSION", "Classic Foundry Assistants API", "current definition"));
            String model = text(version.properties().path("modelDeploymentName"));
            if (model != null) deployments.stream().filter(deployment -> model.equalsIgnoreCase(deployment.name())).findFirst()
                    .ifPresent(deployment -> {
                        relationships.add(direct(version.id(), deployment.id(), "USES_MODEL", "Classic Foundry Assistants API", "model"));
                        relationships.add(direct(agent.id(), deployment.id(), "USES_MODEL", "Classic Foundry Assistants API", "active model"));
                    });
            String promptDigest = text(version.properties().path("promptDigest"));
            if (promptDigest != null) {
                String promptId = version.id() + "/prompts/instructions";
                artifacts.add(new ArtifactObservation(promptId, "AI_PROMPT", "AZURE_CLASSIC_FOUNDRY_PROMPT", "Prompt", Map.of(
                        "promptDigest", promptDigest,
                        "digestAlgorithm", text(version.properties().path("digestAlgorithm")),
                        "digestKeyVersion", text(version.properties().path("digestKeyVersion")))));
                relationships.add(direct(version.id(), promptId, "USES_PROMPT", "Classic Foundry Assistants API", "instructions"));
            }
            for (AzureResource tool : agentTools(List.of(version))) {
                addArtifact(artifacts, included, tool, "AZURE_CLASSIC_FOUNDRY_AGENT_TOOLS", snapshot);
                relationships.add(direct(version.id(), tool.id(), "USES_TOOL", "Classic Foundry Assistants API", "tools"));
                relationships.add(direct(agent.id(), tool.id(), "USES_TOOL", "Classic Foundry Assistants API", "active tools"));
            }
        }
    }

    /**
     * Produces a stable active-version node while keeping definition lineage outside membership.
     * The agent-level model/tool edges remain the active projection consumed by existing systems.
     */
    private void addFoundryVersionProjection(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            List<AzureResource> agents,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        if (!snapshot.resources().getOrDefault("AZURE_FOUNDRY_AGENT_VERSIONS", List.of()).isEmpty()) {
            return;
        }
        List<AzureResource> deployments = snapshot.resources().getOrDefault("AZURE_FOUNDRY_DEPLOYMENTS", List.of());
        for (AzureResource agent : agents) {
            String version = text(agent.properties().path("agentVersion"));
            if (version == null) version = "active";
            String versionId = agent.id() + "/versions/" + version.replaceAll("[^A-Za-z0-9._-]", "_");
            if (included.add(versionId)) {
                artifacts.add(new ArtifactObservation(versionId, "AI_AGENT_VERSION", "AZURE_FOUNDRY_AGENT_VERSION",
                        agent.name() + " v" + version, Map.of("version", version, "sourceType", "AZURE_FOUNDRY")));
            }
            relationships.add(direct(versionId, agent.id(), "VERSION_OF", "Azure Foundry Agents API", "versions.latest"));
            relationships.add(direct(agent.id(), versionId, "ACTIVE_VERSION", "Azure Foundry Agents API", "versions.latest"));
            String model = text(agent.properties().path("modelDeploymentName"));
            if (model != null) deployments.stream().filter(deployment -> model.equalsIgnoreCase(deployment.name())).findFirst()
                    .ifPresent(deployment -> relationships.add(direct(versionId, deployment.id(), "USES_MODEL",
                            "Azure Foundry Agents API", "versions.latest.definition.model")));
            for (AzureResource tool : agentTools(List.of(agent))) {
                addArtifact(artifacts, included, tool, "AZURE_FOUNDRY_AGENT_TOOLS", snapshot);
                relationships.add(direct(versionId, tool.id(), "USES_TOOL", "Azure Foundry Agents API",
                        "versions.latest.definition.tools"));
            }
        }
    }

    /**
     * Adds MCP inventory from the published Foundry v1 agent definition only. This never
     * resolves, fetches, handshakes with, or enumerates an MCP endpoint. Header names, values,
     * tool schemas and arguments remain in the provider response and are intentionally omitted.
     */
    private void addFoundryMcpRelationships(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            List<AzureResource> agents,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        Map<String, AzureResource> connections = new LinkedHashMap<>();
        for (AzureResource connection : snapshot.resources().getOrDefault("AZURE_FOUNDRY_CONNECTIONS", List.of())) {
            if (hasText(connection.id())) connections.put(connection.id().toLowerCase(Locale.ROOT), connection);
            if (hasText(connection.name())) connections.put(connection.name().toLowerCase(Locale.ROOT), connection);
        }
        for (AzureResource agent : agents) {
            JsonNode tools = agent.properties().path("tools");
            if (!tools.isArray()) continue;
            for (JsonNode tool : tools) {
                if (!"mcp".equalsIgnoreCase(text(tool.path("type")))) continue;
                String endpoint = normalizedMcpEndpoint(firstText(tool, "server_url", "serverUrl", "url"));
                if (endpoint == null) continue;
                String serverId = (agent.parentId() == null ? agent.id() : agent.parentId())
                        + "/mcp-servers/" + sha256(endpoint).substring(0, 24);
                String configuredAuthType = configuredMcpAuthType(tool);
                AzureResource server = new AzureResource(serverId, serverId, endpointHost(endpoint),
                        "Microsoft.Foundry/projects/agents/mcpServers", "FoundryMcpServer", agent.location(),
                        agent.subscriptionId(), agent.resourceGroup(), objectMapper.createObjectNode(),
                        objectMapper.createObjectNode(), objectMapper.createObjectNode(), Map.of(), agent.id());
                String connectionRef = firstText(tool, "project_connection_id", "projectConnectionId", "connection_id", "connectionId");
                AzureResource connection = connectionRef == null ? null : connections.get(connectionRef.toLowerCase(Locale.ROOT));
                if (included.add(server.id())) {
                    // Attributes are constructed locally rather than copied from the tool definition.
                    // This is the only metadata persisted for a Foundry MCP server.
                    artifacts.add(new ArtifactObservation(server.id(), "MCP_SERVER", "AZURE_FOUNDRY_MCP_SERVER",
                            endpointHost(endpoint), mcpServerSettings(endpoint, configuredAuthType, connection)));
                }
                relationships.add(direct(agent.id(), server.id(), "CONNECTS_TO_MCP",
                        "Foundry Agents v1 definition API", "tools[type=mcp].server_url"));
                if (connection != null) {
                    addArtifact(artifacts, included, connection, "AZURE_FOUNDRY_CONNECTIONS", snapshot);
                    relationships.add(direct(agent.id(), connection.id(), "USES_DATA_CONNECTION",
                            "Foundry Agents v1 definition API", "tools[type=mcp].project_connection_id"));
                }
            }
        }
    }

    /** A custom header or an unread connection does not prove a login, so the last value is then left out. */
    static Map<String, Object> mcpServerSettings(String endpoint, String authType, AzureResource connection) {
        Map<String, Object> values = new LinkedHashMap<>(Map.of("endpointHost", endpointHost(endpoint),
                "endpointExposure", "EXTERNAL_ENDPOINT", "configuredAuthType", authType));
        values.put("foundryAuthAuthoritative", null);
        if ("NONE".equals(authType)) values.put("foundryAuthAuthoritative", false);
        if ("OAUTH".equals(authType) || "MANAGED_IDENTITY".equals(authType)) values.put("foundryAuthAuthoritative", true);
        String login = connection == null ? null : text(connection.properties().path("authType"));
        if ("PROJECT_CONNECTION".equals(authType) && login != null) {
            values.put("foundryAuthAuthoritative", !"None".equalsIgnoreCase(login));
        }
        return values;
    }

    static String configuredMcpAuthType(JsonNode tool) {
        if (firstText(tool, "project_connection_id", "projectConnectionId", "connection_id", "connectionId") != null) {
            return "PROJECT_CONNECTION";
        }
        JsonNode headers = tool.path("headers");
        if (headers.isObject() && headers.size() > 0) return "CUSTOM_HEADER";
        String auth = firstText(tool, "authentication_type", "authenticationType", "auth_type", "authType");
        if (auth == null) return "UNKNOWN";
        String normalized = auth.toUpperCase(Locale.ROOT).replace('-', '_');
        return switch (normalized) {
            case "OAUTH", "OAUTH2" -> "OAUTH";
            case "MANAGED_IDENTITY", "MANAGEDIDENTITY" -> "MANAGED_IDENTITY";
            case "NONE", "NO_AUTH" -> "NONE";
            default -> "UNKNOWN";
        };
    }

    private static String firstText(JsonNode node, String... fields) {
        for (String field : fields) {
            String value = text(node.path(field));
            if (value != null) return value;
        }
        return null;
    }

    static String normalizedMcpEndpoint(String value) {
        if (value == null || value.isBlank() || value.length() > 2_048) return null;
        try {
            URI uri = URI.create(value.trim());
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                    || uri.getHost().isBlank() || uri.getUserInfo() != null) return null;
            return "https://" + uri.getHost().toLowerCase(Locale.ROOT)
                    + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }

    private static String endpointHost(String endpoint) {
        return URI.create(endpoint).getHost();
    }

    /** Links only explicit names/IDs in stable Search knowledge definitions; no proximity inference. */
    private void addSearchKnowledgeBaseRelationships(
            List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships, Set<String> included,
            List<AzureResource> knowledgeBases, AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        List<AzureResource> sources = snapshot.resources().getOrDefault("AZURE_SEARCH_KNOWLEDGE_SOURCES", List.of());
        for (AzureResource base : knowledgeBases) {
            for (String reference : references(base.properties(), "knowledgeSources", "knowledgeSourceNames")) {
                findByNameOrId(sources, reference).ifPresent(source -> {
                    addArtifact(artifacts, included, source, "AZURE_SEARCH_KNOWLEDGE_SOURCES", snapshot);
                    relationships.add(direct(base.id(), source.id(), "USES_DATA_SOURCE",
                            "Azure AI Search knowledge base API", "knowledgeSources"));
                });
            }
            // Managed Search MCP identity is derived from the trusted service resource ID and KB name;
            // no provider-returned endpoint is stored or requested.
            String serverId = base.parentId() + "/managed-mcp/" + sha256(base.name() == null ? base.id() : base.name()).substring(0, 24);
            if (included.add(serverId)) {
                artifacts.add(new ArtifactObservation(serverId, "MCP_SERVER", "AZURE_SEARCH_MCP_SERVER",
                        base.name() == null ? "Search managed MCP" : base.name() + " managed MCP",
                        Map.of("endpointExposure", "UNKNOWN", "configuredAuthType", "UNKNOWN", "managed", true)));
            }
            relationships.add(direct(base.id(), serverId, "EXPOSES_MCP",
                    "Azure AI Search knowledge base API", "managedMcpIdentity"));
        }
    }

    private void addSearchKnowledgeSourceRelationships(
            List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships, Set<String> included,
            List<AzureResource> sources, AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        List<AzureResource> indexes = snapshot.resources().getOrDefault("AZURE_SEARCH_INDEXES", List.of());
        for (AzureResource source : sources) {
            for (String reference : references(source.properties(), "searchIndexName", "indexName", "targetIndexName")) {
                findByNameOrId(indexes, reference).ifPresent(index -> {
                    addArtifact(artifacts, included, index, "AZURE_SEARCH_INDEXES", snapshot);
                    relationships.add(direct(source.id(), index.id(), "USES_SEARCH_INDEX",
                            "Azure AI Search knowledge source API", "searchIndexName"));
                });
            }
        }
    }

    private List<String> references(JsonNode properties, String... fields) {
        List<String> values = new ArrayList<>();
        for (String field : fields) {
            JsonNode node = properties.path(field);
            if (node.isTextual() && text(node) != null) values.add(text(node));
            if (node.isArray()) for (JsonNode entry : node) {
                String value = entry.isTextual() ? text(entry) : firstText(entry, "name", "id");
                if (value != null) values.add(value);
            }
        }
        return values;
    }

    private java.util.Optional<AzureResource> findByNameOrId(List<AzureResource> resources, String reference) {
        return resources.stream().filter(resource -> reference.equalsIgnoreCase(resource.name())
                || reference.equalsIgnoreCase(resource.id())).findFirst();
    }

    /** Uses only indexer definition identifiers; no Search query or document endpoint is called. */
    private void addSearchIndexerRelationships(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            List<AzureResource> indexers,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        for (AzureResource indexer : indexers) {
            linkSearchDefinition(artifacts, relationships, included, indexer,
                    text(indexer.properties().path("dataSourceName")), "AZURE_SEARCH_DATA_SOURCES",
                    "USES_DATA_SOURCE", "dataSourceName", snapshot);
            linkSearchDefinition(artifacts, relationships, included, indexer,
                    text(indexer.properties().path("targetIndexName")), "AZURE_SEARCH_INDEXES",
                    "USES_SEARCH_INDEX", "targetIndexName", snapshot);
            linkSearchDefinition(artifacts, relationships, included, indexer,
                    text(indexer.properties().path("skillsetName")), "AZURE_SEARCH_SKILLSETS",
                    "USES_TOOL", "skillsetName", snapshot);
        }
    }

    private void linkSearchDefinition(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            AzureResource source,
            String targetName,
            String targetFamily,
            String type,
            String field,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        if (targetName == null) return;
        var target = snapshot.resources().getOrDefault(targetFamily, List.of()).stream()
                .filter(candidate -> targetName.equalsIgnoreCase(candidate.name()))
                .findFirst();
        if (target.isPresent()) {
            addArtifact(artifacts, included, target.get(), targetFamily, snapshot);
            relationships.add(direct(source.id(), target.get().id(), type,
                    "Azure AI Search definition API", field));
            return;
        }
        AzureResource unresolved = new AzureResource(
                source.id() + "/references/" + targetFamily.toLowerCase(Locale.ROOT) + "/" + targetName,
                source.id() + "/references/" + targetFamily.toLowerCase(Locale.ROOT) + "/" + targetName,
                targetName, "Scout/metadataReference", "MetadataReference", source.location(),
                source.subscriptionId(), source.resourceGroup(), objectMapper.createObjectNode(),
                objectMapper.createObjectNode(), objectMapper.createObjectNode(), Map.of(), source.id());
        addArtifact(artifacts, included, unresolved, "AZURE_REFERENCE", snapshot);
        relationships.add(inferred(source.id(), unresolved.id(), type,
                "Azure AI Search definition API", field));
    }

    private void addRaiPolicyRelationships(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            List<AzureResource> policies,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        for (AzureResource deployment : snapshot.resources()
                .getOrDefault("AZURE_FOUNDRY_DEPLOYMENTS", List.of())) {
            String policyName = text(deployment.properties().path("raiPolicyName"));
            if (policyName == null) continue;
            policies.stream()
                    .filter(policy -> policyName.equalsIgnoreCase(policy.name()))
                    .filter(policy -> policy.parentId() != null
                            && policy.parentId().equalsIgnoreCase(deployment.parentId()))
                    .findFirst()
                    .ifPresent(policy -> {
                        addArtifact(artifacts, included, deployment, "AZURE_FOUNDRY_DEPLOYMENTS", snapshot);
                        relationships.add(direct(deployment.id(), policy.id(), "USES_GUARDRAIL",
                                "Azure Resource Manager", "properties.raiPolicyName"));
                    });
        }
    }

    private ObservationEnvelopeV1 envelope(
            Tenant tenant,
            ConnectorSecret connector,
            UUID runId,
            ScopePayload payload
    ) {
        String region = payload.region();
        String scopeKey = "AZURE:" + connector.subscriptionId() + ":" + region + ":" + payload.family();
        String content = json(Map.of(
                "artifacts", payload.artifacts(),
                "relationships", payload.relationships(),
                "status", payload.status()));
        return new ObservationEnvelopeV1(
                AiSecurityObservationService.CONTRACT_VERSION,
                runId,
                connector.id(),
                tenant.getId(),
                "AZURE",
                connector.azureTenantId(),
                connector.subscriptionId(),
                region,
                payload.family(),
                scopeKey,
                0,
                1,
                runId + ":" + scopeKey + ":0",
                sha256(content),
                Instant.now(),
                payload.status(),
                payload.artifacts(),
                payload.relationships(),
                payload.diagnostics());
    }

    private ScopePayload unsupported(String family, String region, String code, String message) {
        return new ScopePayload(
                family,
                region,
                ScopeStatus.UNSUPPORTED_API,
                List.of(),
                List.of(),
                List.of(diagnostic(code, message, false, family)));
    }

    private Diagnostic diagnostic(String code, String message, boolean retryable, String family) {
        return new Diagnostic(
                code,
                message,
                retryable,
                "ACCESS_DENIED".equals(code) ? permissionMatrix.requiredPermissions(family) : List.of(),
                UUID.randomUUID().toString());
    }

    private Map<String, AzureResource> index(Map<String, List<AzureResource>> resources) {
        Map<String, AzureResource> values = new LinkedHashMap<>();
        resources.values().forEach(list -> list.forEach(resource -> {
            if (resource.id() != null) values.put(resource.id(), resource);
        }));
        return values;
    }

    private AzureResource syntheticIdentity(AzureResource bot, String principalId) {
        String id = "azure-identity:" + principalId.toLowerCase(Locale.ROOT);
        return new AzureResource(
                id, id, principalId, "Microsoft.ManagedIdentity/principals", "ManagedIdentity",
                "GLOBAL", bot.subscriptionId(), bot.resourceGroup(),
                objectMapper.createObjectNode(), objectMapper.createObjectNode(),
                objectMapper.createObjectNode(), Map.of(), bot.id());
    }

    private void addManagedIdentity(
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            Set<String> included,
            AzureResource resource,
            String resourceFamily,
            String principalId,
            String evidenceField,
            AzureAiManagementClient.DiscoverySnapshot snapshot
    ) {
        AzureResource identity = syntheticIdentity(resource, principalId);
        addArtifact(artifacts, included, resource, resourceFamily, snapshot);
        addArtifact(artifacts, included, identity, "AZURE_IDENTITY", snapshot);
        relationships.add(direct(resource.id(), identity.id(), "USES_MANAGED_IDENTITY",
                "Azure Resource Manager", evidenceField));
    }

    private AzureResource syntheticPrincipal(AzureResource assignment, String principalId) {
        String id = "azure-identity:" + principalId.toLowerCase(Locale.ROOT);
        return new AzureResource(
                id,
                id,
                principalId,
                "Microsoft.ManagedIdentity/principals",
                "AzurePrincipal",
                "GLOBAL",
                assignment.subscriptionId(),
                null,
                objectMapper.createObjectNode(),
                objectMapper.createObjectNode(),
                objectMapper.createObjectNode(),
                Map.of(),
                null);
    }

    private String artifactType(String family) {
        if (Set.of("AZURE_FOUNDRY_AGENT_ROUTES", "AZURE_FOUNDRY_AGENT_APPLICATIONS", "AZURE_FOUNDRY_AGENT_DEPLOYMENTS").contains(family)) return "SUPPORTING_RESOURCE";
        if ("AZURE_FOUNDRY_AGENT_VERSIONS".equals(family) || "AZURE_CLASSIC_FOUNDRY_AGENT_VERSIONS".equals(family)) return "AI_AGENT_VERSION";
        if ("AZURE_FOUNDRY_AGENT_TOOLS".equals(family) || "AZURE_CLASSIC_FOUNDRY_AGENT_TOOLS".equals(family)) return "AI_TOOL";
        if ("AZURE_FOUNDRY_DEPLOYMENTS".equals(family) || "AZURE_ML_MODELS".equals(family)) return "AI_MODEL";
        if ("AZURE_FOUNDRY_AGENTS".equals(family) || "AZURE_CLASSIC_FOUNDRY_AGENTS".equals(family) || "AZURE_BOT_SERVICES".equals(family)) return "AI_AGENT";
        if ("AZURE_RAI_POLICIES".equals(family)) return "AI_GUARDRAIL";
        if ("AZURE_SEARCH_KNOWLEDGE_BASES".equals(family)) return "KNOWLEDGE_BASE";
        if ("AZURE_SEARCH_KNOWLEDGE_SOURCES".equals(family)
                || "AZURE_SEARCH_DATA_SOURCES".equals(family)) return "DATA_SOURCE";
        if ("AZURE_SEARCH_INDEXES".equals(family)) return "SEARCH_INDEX";
        if ("AZURE_STORAGE_ACCOUNTS".equals(family)) return "DATA_STORE";
        if ("AZURE_FABRIC_CAPACITIES".equals(family)) return "DATA_STORE";
        return "OTHER_AI_ARTIFACT";
    }

    private String nativeKind(String family) {
        return family == null ? "AZURE_RESOURCE" : family.replaceFirst("^AZURE_", "AZURE_");
    }

    private String relationship(String family) {
        return switch (family) {
            case "AZURE_FOUNDRY_PROJECTS" -> "CONTAINS_PROJECT";
            case "AZURE_FOUNDRY_DEPLOYMENTS" -> "DEPLOYS_MODEL";
            case "AZURE_FOUNDRY_AGENT_TOOLS" -> "USES_TOOL";
            case "AZURE_ML_DEPLOYMENTS" -> "HAS_DEPLOYMENT";
            case "AZURE_ML_PIPELINES" -> "RUNS_PIPELINE";
            case "AZURE_BOT_CHANNELS" -> "HAS_CHANNEL";
            case "AZURE_DIAGNOSTIC_SETTINGS" -> "LOGS_TO";
            default -> "CONTAINS_RESOURCE";
        };
    }

    private RelationshipObservation direct(
            String source, String target, String type, String sourceApi, String field) {
        return new RelationshipObservation(source, target, type, Map.of(
                "confidence", "DIRECT",
                "evidence", Map.of("sourceApi", sourceApi, "field", field)));
    }

    private RelationshipObservation inferred(
            String source, String target, String type, String sourceApi, String field) {
        return new RelationshipObservation(source, target, type, Map.of(
                "confidence", "INFERRED",
                "evidence", Map.of("sourceApi", sourceApi, "field", field)));
    }

    private String resourceFamily(String type) {
        if (type == null) return null;
        String normalized = type.toLowerCase(Locale.ROOT);
        if (normalized.equals("microsoft.cognitiveservices/accounts")) return "AZURE_AI_ACCOUNTS";
        if (normalized.equals("microsoft.cognitiveservices/accounts/projects")) return "AZURE_FOUNDRY_PROJECTS";
        if (normalized.equals("microsoft.cognitiveservices/accounts/deployments")) {
            return "AZURE_FOUNDRY_DEPLOYMENTS";
        }
        if (normalized.equals("microsoft.cognitiveservices/accounts/raipolicies")) {
            return "AZURE_RAI_POLICIES";
        }
        if (normalized.contains("/agentdeployments")) return "AZURE_FOUNDRY_AGENTS";
        if (normalized.equals("microsoft.foundry/projects/agents")) return "AZURE_FOUNDRY_AGENTS";
        if (normalized.equals("microsoft.machinelearningservices/workspaces")) return "AZURE_ML_WORKSPACES";
        if (normalized.contains("/models")) return "AZURE_ML_MODELS";
        if (normalized.contains("/onlineendpoints/") && normalized.endsWith("/deployments")) {
            return "AZURE_ML_DEPLOYMENTS";
        }
        if (normalized.contains("/onlineendpoints")) return "AZURE_ML_ENDPOINTS";
        if (normalized.contains("/computes")) return "AZURE_ML_COMPUTE";
        if (normalized.contains("/jobs")) return "AZURE_ML_JOBS";
        if (normalized.equals("microsoft.search/searchservices")) return "AZURE_SEARCH_SERVICES";
        if (normalized.equals("microsoft.botservice/botservices")) return "AZURE_BOT_SERVICES";
        if (normalized.endsWith("/channels")) return "AZURE_BOT_CHANNELS";
        if (normalized.equals("microsoft.insights/diagnosticsettings")) return "AZURE_DIAGNOSTIC_SETTINGS";
        if (normalized.equals("microsoft.managedidentity/principals")) return "AZURE_BOT_IDENTITIES";
        return "AZURE_SUPPORTING_RESOURCE";
    }

    private List<String> scopeRegions(
            String family,
            ConnectorSecret connector,
            List<AzureResource> resources
    ) {
        if (isGlobalFamily(family)) {
            return List.of("GLOBAL");
        }
        LinkedHashSet<String> regions = new LinkedHashSet<>();
        if (connector.regions() != null) {
            connector.regions().stream()
                    .filter(this::hasText)
                    .map(value -> value.toLowerCase(Locale.ROOT))
                    .forEach(regions::add);
        }
        if (!regions.isEmpty()) {
            return List.copyOf(regions);
        }
        resources.stream()
                .map(AzureResource::location)
                .filter(this::hasText)
                .filter(value -> !"GLOBAL".equalsIgnoreCase(value))
                .map(value -> value.toLowerCase(Locale.ROOT))
                .forEach(regions::add);
        return List.copyOf(regions);
    }

    private boolean isGlobalFamily(String family) {
        return family.endsWith("_GLOBAL") || family.startsWith("AZURE_BOT");
    }

    private boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private boolean hasTool(JsonNode properties, String expected) {
        JsonNode tools = properties.path("tools");
        if (!tools.isArray()) return false;
        for (JsonNode tool : tools) {
            String type = text(tool.path("type"));
            if (expected.equalsIgnoreCase(type)) return true;
        }
        return false;
    }

    private int size(JsonNode node) {
        return node != null && node.isArray() ? node.size() : 0;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> toMap(JsonNode node) {
        return node == null || !node.isObject()
                ? Map.of()
                : objectMapper.convertValue(node, Map.class);
    }

    private static String text(JsonNode node) {
        return node == null || node.isMissingNode() || node.isNull() || node.asText().isBlank()
                ? null : node.asText();
    }

    private String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private String json(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to serialize Azure AI Security observation", exception);
        }
    }

    private String sha256(String value) {
        try {
            return java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to hash Azure AI Security observation", exception);
        }
    }

    @Override
    public String failureCode(Exception exception) {
        if (exception instanceof AzureApiException azureException) {
            return azureException.failure().code();
        }
        if (exception instanceof AiSecurityAzureAdmissionService.AdmissionException) {
            return "THROTTLED";
        }
        if (exception instanceof AiGridBudgetService.BudgetExceededException) {
            return "BUDGET_THROTTLED";
        }
        if (exception instanceof IllegalArgumentException) {
            return "INVALID_CONFIGURATION";
        }
        return "AZURE_DISCOVERY_" + exception.getClass().getSimpleName().toUpperCase(Locale.ROOT);
    }

    @Override
    public String safeFailureMessage(String code) {
        return switch (code) {
            case "AZURE_AUTHENTICATION_FAILED" -> "Azure authentication failed";
            case "AZURE_TENANT_MISMATCH" -> "Azure tenant does not match the connector";
            case "ACCESS_DENIED" -> "Azure permissions are insufficient for discovery";
            case "THROTTLED" -> "Azure temporarily throttled AI Security discovery";
            case "BUDGET_THROTTLED" -> "AI Security scan was deferred by the tenant budget policy";
            case "PAGE_BUDGET_EXCEEDED" -> "Azure discovery reached its configured page budget; this scope is partial";
            case "INVALID_CONFIGURATION" -> "Azure connector configuration is incomplete or invalid";
            case "TIMEOUT" -> "Azure discovery timed out";
            default -> "Azure AI Security discovery could not be completed";
        };
    }

    private record ScopePayload(
            String family,
            String region,
            ScopeStatus status,
            List<ArtifactObservation> artifacts,
            List<RelationshipObservation> relationships,
            List<Diagnostic> diagnostics
    ) {
    }

    public record DiscoveryResult(UUID runId, int artifactsObserved, int incompleteScopes) {
    }
}
