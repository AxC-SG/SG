package com.prototype.vulnwatch.aisecurity.azure;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AzureAiManagementClientTest {

    private final AzureAiManagementClient client = new AzureAiManagementClient(
            new ObjectMapper(),
            new AzurePolicyPermissionMatrix());

    @Test
    void acceptsOnlyThePinnedAzureManagementHost() {
        assertDoesNotThrow(() -> client.validateManagementUri(
                URI.create("https://management.azure.com/subscriptions/example/resources")));

        var exception = assertThrows(
                AzureAiManagementClient.AzureApiException.class,
                () -> client.validateManagementUri(
                        URI.create("https://management.azure.com.attacker.example/steal")));
        assertEquals("INVALID_CONFIGURATION", exception.failure().code());
    }

    @Test
    void rejectsDowngradesAndEmbeddedCredentials() {
        assertThrows(
                AzureAiManagementClient.AzureApiException.class,
                () -> client.validateManagementUri(
                        URI.create("http://management.azure.com/subscriptions/example")));
        assertThrows(
                AzureAiManagementClient.AzureApiException.class,
                () -> client.validateManagementUri(
                        URI.create("https://user@management.azure.com/subscriptions/example")));
    }

    @Test
    void permitsOnlyPinnedAzureSearchDataPlaneHosts() {
        assertDoesNotThrow(() -> client.validateSearchUri(
                URI.create("https://pilot.search.windows.net/indexes?api-version=2024-07-01")));
        assertDoesNotThrow(() -> client.validateSearchUri(
                URI.create("https://pilot.search.azure.com/indexes?api-version=2024-07-01")));
        var exception = assertThrows(
                AzureAiManagementClient.AzureApiException.class,
                () -> client.validateSearchUri(URI.create("https://pilot.search.windows.net.attacker.example/indexes")));
        assertEquals("INVALID_CONFIGURATION", exception.failure().code());
    }

    @Test
    void permitsOnlyPinnedAzureFoundryDataPlaneHosts() {
        assertDoesNotThrow(() -> client.validateFoundryUri(
                URI.create("https://pilot.services.ai.azure.com/api/projects/demo/agents?api-version=v1")));
        var exception = assertThrows(
                AzureAiManagementClient.AzureApiException.class,
                () -> client.validateFoundryUri(
                        URI.create("https://pilot.services.ai.azure.com.attacker.example/api/projects/demo/agents")));
        assertEquals("INVALID_CONFIGURATION", exception.failure().code());
    }

    @Test
    void pinsGraphAgentIdentityEndpointForDirectoryInventory() {
        assertDoesNotThrow(() -> client.validateGraphUri(URI.create(
                "https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$skiptoken=next")));
        assertThrows(AzureAiManagementClient.AzureApiException.class,
                () -> client.validateGraphUri(URI.create(
                        "https://graph.microsoft.com.attacker.example/v1.0/servicePrincipals/microsoft.graph.agentIdentity")));
        assertThrows(AzureAiManagementClient.AzureApiException.class,
                () -> client.validateGraphUri(URI.create("https://graph.microsoft.com/v1.0/users")));
    }

    @Test
    void classifiesSubscriptionRoleAssignmentsAsGlobalRbac() {
        assertEquals(
                "AZURE_RBAC_GLOBAL",
                client.family("Microsoft.Authorization/roleAssignments"));
    }

    @Test
    void classifiesRaiPoliciesAsFirstClassDiscoveryResources() {
        assertEquals(
                "AZURE_RAI_POLICIES",
                client.family("Microsoft.CognitiveServices/accounts/raiPolicies"));
    }

    @Test
    void classifiesFoundryProjectAgentsAsFirstClassDiscoveryResources() {
        assertEquals("AZURE_FOUNDRY_AGENTS", client.family("Microsoft.Foundry/projects/agents"));
    }

    @Test
    void advancesFoundryPaginationWithABoundedEncodedCursor() {
        ObjectNode page = new ObjectMapper().createObjectNode()
                .put("has_more", true)
                .put("last_id", "agent/id with spaces");
        assertEquals(
                "https://pilot.services.ai.azure.com/api/projects/demo/agents?api-version=v1&after=agent%2Fid%20with%20spaces",
                client.nextFoundryPageUrl(
                        "https://pilot.services.ai.azure.com/api/projects/demo/agents?api-version=v1", page));
    }

    @Test
    void rejectsIncompleteFoundryPaginationState() {
        ObjectNode page = new ObjectMapper().createObjectNode().put("has_more", true);
        assertThrows(AzureAiManagementClient.AzureApiException.class,
                () -> client.nextFoundryPageUrl(
                        "https://pilot.services.ai.azure.com/api/projects/demo/agents?api-version=v1", page));
    }

    @Test
    void exposesOnlySanitizedStatusAndProviderCodeForProviderFailures() {
        var failure = client.failure(400,
                "{\"error\":{\"code\":\"InvalidRequest\",\"message\":\"secret=do-not-leak\"}}");

        assertEquals("PROVIDER_UNAVAILABLE", failure.code());
        assertEquals(400, failure.statusCode());
        assertFalse(failure.retryable());
        assertTrue(failure.message().contains("HTTP 400"));
        assertTrue(failure.message().contains("InvalidRequest"));
        assertFalse(failure.message().contains("do-not-leak"));

        var unsafeCode = client.failure(400, "{\"error\":{\"code\":\"bad code\"}}");
        assertFalse(unsafeCode.message().contains("bad code"));
    }

    @Test
    void honorsAndBoundsAzureRetryHeaders() {
        HttpHeaders milliseconds = HttpHeaders.of(
                Map.of("x-ms-retry-after-ms", List.of("1200")), (name, value) -> true);
        HttpHeaders excessive = HttpHeaders.of(
                Map.of("Retry-After", List.of("600")), (name, value) -> true);

        assertEquals(Duration.ofMillis(1200), client.retryDelay(milliseconds, 1));
        assertEquals(Duration.ofSeconds(5), client.retryDelay(excessive, 1));
    }

    @Test
    void classifiesMlDeploymentsAndPipelineJobs() {
        assertEquals(
                "AZURE_ML_DEPLOYMENTS",
                client.family("Microsoft.MachineLearningServices/workspaces/onlineEndpoints/deployments"));
        var properties = new ObjectMapper().createObjectNode().put("jobType", "Pipeline");
        var resource = new AzureAiManagementClient.AzureResource(
                "/subscriptions/sub/jobs/job-1",
                "/subscriptions/sub/jobs/job-1",
                "job-1",
                "Microsoft.MachineLearningServices/workspaces/jobs",
                null,
                "eastus",
                "sub",
                "rg",
                new ObjectMapper().createObjectNode(),
                properties,
                new ObjectMapper().createObjectNode(),
                Map.of(),
                "/subscriptions/sub/workspaces/ws-1");

        assertTrue(client.isPipelineJob(resource));
    }
}
