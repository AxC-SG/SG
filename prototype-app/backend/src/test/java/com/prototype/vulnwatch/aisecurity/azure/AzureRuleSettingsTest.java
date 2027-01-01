package com.prototype.vulnwatch.aisecurity.azure;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.azure.core.credential.AccessToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.azure.AzureAiManagementClient.AzureResource;
import com.prototype.vulnwatch.aisecurity.azure.AzureAiManagementClient.DiscoverySnapshot;
import com.prototype.vulnwatch.aisecurity.azure.AzureAiManagementClient.RoleEvidence;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.client.http.CheckedHttpTransport;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import reactor.core.publisher.Mono;

/** A setting that Azure did not return must be null, which clears an older value, and never recorded as safe. */
class AzureRuleSettingsTest {
    private static final String PRINCIPAL = "11111111-2222-3333-4444-555555555555";
    private static final String ACCOUNT = "/subscriptions/sub/resourcegroups/rg/providers/microsoft.cognitiveservices/accounts/a";
    private final ObjectMapper mapper = new ObjectMapper();
    private final AzureAiDiscoveryService service = new AzureAiDiscoveryService(null, null, null, null, null, null,
            new AzurePolicyPermissionMatrix(), mock(AiSecurityAzureKillSwitchService.class),
            null, null, null, null, null, mapper, null, null, null, true, true, true, true, false, false, 10000);

    @Test
    void storageSettings() throws Exception {
        Map<String, Object> unreadStore = AzureAiDiscoveryService.storageSettings(resource("s", "{}", "{}"));
        for (String key : List.of("storagePublicBlobAccess", "storageSharedKeyAccess", "storagePrivateNetworkBoundary")) {
            assertTrue(unreadStore.containsKey(key));
            assertNull(unreadStore.get(key));
        }
        // The shape Azure returned for a new account: an empty shared-key setting means keys are allowed.
        Map<String, Object> expected = new java.util.HashMap<>(Map.of("storeType", "AZURE_STORAGE", "storagePublicBlobAccess", false,
                "storageSharedKeyAccess", true, "storagePrivateNetworkBoundary", false));
        expected.put("storageSecureTransferTlsBaseline", null);
        expected.put("storageCustomerManagedKey", null);
        assertEquals(expected, AzureAiDiscoveryService.storageSettings(resource("s",
                "{\"allowBlobPublicAccess\":false,\"networkAcls\":{\"defaultAction\":\"Allow\"},\"privateEndpointConnections\":[]}", "{}")));
        Map<String, Object> closed = AzureAiDiscoveryService.storageSettings(resource("s",
                "{\"allowSharedKeyAccess\":false,\"publicNetworkAccess\":\"Disabled\",\"networkAcls\":{\"defaultAction\":\"Allow\"}}", "{}"));
        assertEquals(false, closed.get("storageSharedKeyAccess"));
        assertEquals(true, closed.get("storagePrivateNetworkBoundary"));
        assertNull(closed.get("storagePublicBlobAccess"));
        assertNull(AzureAiDiscoveryService.storageSettings(resource("s", "{\"x\":1}", "{}")).get("storagePrivateNetworkBoundary"));
    }

    @Test
    void storageTransportAndKeyAreJudgedOnlyFromWhatWasReturned() throws Exception {
        Map<String, Object> unread = AzureAiDiscoveryService.storageSettings(resource("s", "{}", "{}"));
        assertTrue(unread.containsKey("storageSecureTransferTlsBaseline"));
        assertNull(unread.get("storageSecureTransferTlsBaseline"));
        assertNull(unread.get("storageCustomerManagedKey"));
        Map<String, Object> strict = AzureAiDiscoveryService.storageSettings(resource("s",
                "{\"supportsHttpsTrafficOnly\":true,\"minimumTlsVersion\":\"TLS1_2\",\"encryption\":{\"keySource\":\"Microsoft.Keyvault\"}}", "{}"));
        assertEquals(true, strict.get("storageSecureTransferTlsBaseline"));
        assertEquals(true, strict.get("storageCustomerManagedKey"));
        Map<String, Object> weak = AzureAiDiscoveryService.storageSettings(resource("s",
                "{\"supportsHttpsTrafficOnly\":true,\"minimumTlsVersion\":\"TLS1_0\",\"encryption\":{\"keySource\":\"Microsoft.Storage\"}}", "{}"));
        assertEquals(false, weak.get("storageSecureTransferTlsBaseline"));
        assertEquals(false, weak.get("storageCustomerManagedKey"));
        assertEquals(false, AzureAiDiscoveryService.secureTransport(mapper.readTree("{\"supportsHttpsTrafficOnly\":false}")),
                "Plain HTTP fails whatever the TLS setting");
        assertNull(AzureAiDiscoveryService.secureTransport(mapper.readTree("{\"supportsHttpsTrafficOnly\":true}")),
                "No minimum TLS version returned is unknown");
    }

    @Test
    void searchKeysAndSharedPrivateLinks() throws Exception {
        assertNull(AzureAiDiscoveryService.searchCustomerManagedKey(mapper.readTree("{}")));
        assertEquals(false, AzureAiDiscoveryService.searchCustomerManagedKey(mapper.readTree(
                "{\"encryptionWithCmk\":{\"enforcement\":\"Unspecified\",\"encryptionComplianceStatus\":\"Compliant\"}}")));
        assertEquals(false, AzureAiDiscoveryService.searchCustomerManagedKey(mapper.readTree(
                "{\"encryptionWithCmk\":{\"enforcement\":\"Enabled\",\"encryptionComplianceStatus\":\"NonCompliant\"}}")));
        assertEquals(true, AzureAiDiscoveryService.searchCustomerManagedKey(mapper.readTree(
                "{\"encryptionWithCmk\":{\"enforcement\":\"Enabled\",\"encryptionComplianceStatus\":\"Compliant\"}}")));
        assertNull(AzureAiDiscoveryService.sharedPrivateLink(mapper.readTree("{}")));
        assertEquals(false, AzureAiDiscoveryService.sharedPrivateLink(mapper.readTree("{\"sharedPrivateLinkResources\":[]}")));
        assertEquals(false, AzureAiDiscoveryService.sharedPrivateLink(mapper.readTree(
                "{\"sharedPrivateLinkResources\":[{\"properties\":{\"status\":\"Pending\"}}]}")));
        assertEquals(true, AzureAiDiscoveryService.sharedPrivateLink(mapper.readTree(
                "{\"sharedPrivateLinkResources\":[{\"properties\":{\"status\":\"Approved\"}}]}")));
    }

    @Test
    void aSearchServiceNeedsAPrivateLinkOnlyForADatabaseItReads() throws Exception {
        String none = "[]";
        String sqlLink = "[{\"properties\":{\"status\":\"Approved\",\"groupId\":\"sqlServer\",\"privateLinkResourceId\":"
                + "\"/subscriptions/s/resourceGroups/g/providers/Microsoft.Sql/servers/db\"}}]";
        assertEquals(true, needsLink(none, "azuresql", "{\"dataSourceName\":\"DS\"}"));
        assertEquals(true, needsLink(sqlLink.replace("Approved", "Pending"), "azuresql", "{\"dataSourceName\":\"ds\"}"));
        assertEquals(false, needsLink(sqlLink, "azuresql", "{\"dataSourceName\":\"ds\"}"));
        assertEquals(true, needsLink(sqlLink, "cosmosdb", "{\"dataSourceName\":\"ds\"}"), "A link to SQL does not cover Cosmos DB");
        assertEquals(true, needsLink(none, "mysql", "{\"dataSourceName\":\"ds\"}"));
        assertEquals(false, needsLink(none, "azureblob", "{\"dataSourceName\":\"ds\"}"), "Storage is judged by AGCF-DAT-012");
        assertEquals(false, needsLink(none, "azuresql", "{\"dataSourceName\":\"other\"}"), "Nothing reads this data source");
        assertEquals(false, needsLink(none, "azuresql", "{\"dataSourceName\":\"ds\",\"disabled\":true}"));
        assertNull(needsLink("null", "azuresql", "{\"dataSourceName\":\"ds\"}"), "The links were not returned");
        assertNull(needsLink("[{\"properties\":{\"status\":\"Approved\"}}]", "azuresql", "{\"dataSourceName\":\"ds\"}"));
    }

    @Test
    void aSearchServiceWhoseDefinitionsWereNotReadIsUnknown() throws Exception {
        var denied = new AzureAiManagementClient.AzureApiFailure("denied", "denied", false, 403);
        AzureResource search = resource("svc", "{\"sharedPrivateLinkResources\":[]}", "{}");
        for (String family : List.of("AZURE_SEARCH_DATA_SOURCES", "AZURE_SEARCH_INDEXERS")) {
            assertNull(AzureAiDiscoveryService.databaseWithoutPrivateLink(search, new DiscoverySnapshot(Map.of(), Map.of(family, denied))));
        }
        assertEquals(false, AzureAiDiscoveryService.databaseWithoutPrivateLink(search, new DiscoverySnapshot(Map.of(), Map.of())));
        assertNull(AzureAiDiscoveryService.databaseWithoutPrivateLink(resource("svc", "{}", "{}"), new DiscoverySnapshot(Map.of(), Map.of())));
        RoleEvidence none = new RoleEvidence(Map.of(), Map.of());
        for (boolean enabled : new boolean[] {false, true}) {
            ReflectionTestUtils.setField(service, "searchDataPlaneEnabled", enabled);
            Map<String, Object> settings = attributes("AZURE_SEARCH_SERVICES", search, none);
            assertTrue(settings.containsKey("searchDatabaseWithoutPrivateLink"), "Null clears the value of an earlier scan");
            assertEquals(enabled ? Boolean.FALSE : null, settings.get("searchDatabaseWithoutPrivateLink"),
                    "Reading search definitions is off by default, which proves nothing about databases");
        }
    }

    private Boolean needsLink(String links, String type, String indexer) throws Exception {
        AzureResource search = resource("svc", "{\"sku\":\"x\",\"sharedPrivateLinkResources\":" + links + "}", "{}");
        return AzureAiDiscoveryService.databaseWithoutPrivateLink(search, new DiscoverySnapshot(Map.of(
                "AZURE_SEARCH_DATA_SOURCES", List.of(resource("ds", "{\"type\":\"" + type + "\"}", "{}").withParentId("svc"),
                        resource("ds", "{\"type\":\"azuresql\"}", "{}").withParentId("another-service")),
                "AZURE_SEARCH_INDEXERS", List.of(resource("i", indexer, "{}").withParentId("svc"))), Map.of()));
    }

    @Test
    void mlEgressFollowsTheWorkspaceManagedNetworkFirst() throws Exception {
        JsonNode open = mapper.readTree("{\"egressPublicNetworkAccess\":\"Enabled\"}");
        JsonNode closed = mapper.readTree("{\"egressPublicNetworkAccess\":\"Disabled\"}");
        JsonNode none = mapper.readTree("{\"endpointComputeType\":\"Kubernetes\"}");
        assertEquals(true, AzureAiDiscoveryService.egressRestricted(open, "AllowOnlyApprovedOutbound"));
        assertEquals(false, AzureAiDiscoveryService.egressRestricted(closed, "AllowInternetOutbound"));
        assertEquals(false, AzureAiDiscoveryService.egressRestricted(open, "Disabled"));
        assertEquals(true, AzureAiDiscoveryService.egressRestricted(closed, "Disabled"));
        assertEquals(true, AzureAiDiscoveryService.egressRestricted(closed, null));
        assertNull(AzureAiDiscoveryService.egressRestricted(open, null), "An unknown workspace may override the flag");
        assertNull(AzureAiDiscoveryService.egressRestricted(none, "Disabled"));
        assertEquals("AllowOnlyApprovedOutbound", AzureAiDiscoveryService.isolationMode(mapper.readTree(
                "{\"managedNetwork\":{\"isolationMode\":\"AllowOnlyApprovedOutbound\"}}")));
        assertNull(AzureAiDiscoveryService.isolationMode(mapper.readTree("{}")));
    }

    @Test
    void internetExposure() throws Exception {
        assertNull(open("AZURE_AI_ACCOUNTS", "{}"));
        assertNull(open("AZURE_ML_WORKSPACES", "{\"x\":1}"));
        assertEquals(false, open("AZURE_AI_ACCOUNTS", "{\"publicNetworkAccess\":\"Disabled\"}"));
        // A private endpoint does not close the public address.
        assertEquals(true, open("AZURE_AI_ACCOUNTS",
                "{\"publicNetworkAccess\":\"Enabled\",\"networkAcls\":{\"defaultAction\":\"Allow\"},\"privateEndpointConnections\":[{}]}"));
        assertEquals(false, open("AZURE_AI_ACCOUNTS", "{\"publicNetworkAccess\":\"Enabled\",\"networkAcls\":{\"defaultAction\":\"Deny\"}}"));
        assertEquals(false, open("AZURE_ML_WORKSPACES", "{\"publicNetworkAccess\":\"Enabled\",\"ipAllowlist\":[\"1.2.3.4\"]}"));
        assertEquals(true, open("AZURE_SEARCH_SERVICES", "{\"publicNetworkAccess\":\"Enabled\",\"networkRuleSet\":{\"ipRules\":[]}}"));
        assertEquals(false, open("AZURE_SEARCH_SERVICES", "{\"publicNetworkAccess\":\"Enabled\",\"networkRuleSet\":{\"ipRules\":[{}]}}"));
        assertNull(open("AZURE_SEARCH_SERVICES", "{\"publicNetworkAccess\":\"Enabled\"}"));
    }

    @Test
    void searchLoginIsProvenOnlyByAnIdentityOrByHavingNone() throws Exception {
        String hidden = "{\"credentials\":{\"connectionString\":null},\"identity\":null}";
        assertEquals(true, login(hidden, "{\"hostingMode\":\"default\"}", "{}"));
        assertNull(login(hidden, "{\"hostingMode\":\"default\"}", "{\"type\":\"SystemAssigned\"}"));
        assertNull(login(hidden, "{}", "{}"), "A service that was not read must not look like one without an identity");
        assertEquals(false, login("{\"identity\":{\"@odata.type\":\"#Microsoft.Azure.Search.DataUserAssignedIdentity\"}}",
                "{\"hostingMode\":\"default\"}", "{\"type\":\"UserAssigned\"}"));
        assertNull(login("{\"identity\":{\"@odata.type\":\"#Microsoft.Azure.Search.DataNoneIdentity\"}}", "{\"x\":1}", "{}"));
    }

    @Test
    void botChannelTypeComesOnlyFromTheChannelName() throws Exception {
        assertEquals("SlackChannel", attributes("AZURE_BOT_CHANNELS",
                resource("bot/channels/SlackChannel", "{\"channelName\":\"SlackChannel\"}", "{}"), RoleEvidence.NONE).get("channelName"));
        // The bot's kind is not a channel type, so a channel whose name was not returned has none.
        assertNull(attributes("AZURE_BOT_CHANNELS", resource("bot/channels/x", "{}", "{}"), RoleEvidence.NONE).get("channelName"));
    }

    @Test
    void botIdentityAndToolLogin() throws Exception {
        assertEquals(false, attributes("AZURE_BOT_SERVICES", resource("b", "{\"msaAppType\":\"SingleTenant\",\"msaAppMSIResourceId\":\"\"}", "{}"), RoleEvidence.NONE)
                .get("botManagedIdentityConfigured"));
        assertEquals(true, attributes("AZURE_BOT_SERVICES", resource("b", "{\"msaAppType\":\"UserAssignedMSI\"}", "{}"), RoleEvidence.NONE)
                .get("botManagedIdentityConfigured"));
        assertNull(attributes("AZURE_BOT_SERVICES", resource("b", "{}", "{}"), RoleEvidence.NONE).get("botManagedIdentityConfigured"));
        AzureResource key = resource("c", "{\"authType\":\"ApiKey\"}", "{}");
        AzureResource none = resource("c", "{\"authType\":\"None\"}", "{}");
        assertEquals(true, tool("PROJECT_CONNECTION", key));
        assertEquals(false, tool("PROJECT_CONNECTION", none));
        assertNull(tool("PROJECT_CONNECTION", null));
        assertNull(tool("CUSTOM_HEADER", null));
        assertNull(tool("UNKNOWN", null));
        assertEquals(false, tool("NONE", null));
        assertEquals(true, tool("OAUTH", null));
    }

    @Test
    void settingsThatWereNotReadAreNotCalledSafe() throws Exception {
        for (String[] setting : List.of(new String[] {"AZURE_FOUNDRY_DEPLOYMENTS", "raiPolicyName"}, new String[] {"AZURE_FOUNDRY_AGENTS", "codeInterpreterEnabled"},
                new String[] {"AZURE_ML_ENDPOINTS", "mlLocalAuthEnabled"}, new String[] {"AZURE_SEARCH_SERVICES", "searchLocalAuthEnabled"})) {
            Map<String, Object> values = attributes(setting[0], resource("r", "{}", "{}"), RoleEvidence.NONE);
            assertTrue(values.containsKey(setting[1]), setting[1]);
            assertNull(values.get(setting[1]), setting[1]);
        }
        assertEquals("", attributes("AZURE_FOUNDRY_DEPLOYMENTS", resource("r", "{\"x\":1}", "{}"), RoleEvidence.NONE).get("raiPolicyName"));
        assertEquals(false, attributes("AZURE_FOUNDRY_AGENTS", resource("r", "{\"modelDeploymentName\":\"m\",\"tools\":[]}", "{}"), RoleEvidence.NONE).get("codeInterpreterEnabled"));
        assertEquals(true, attributes("AZURE_SEARCH_SERVICES", resource("r", "{\"x\":1}", "{}"), RoleEvidence.NONE).get("searchLocalAuthEnabled"));
    }

    @Test
    void accountSettingsThatWereNotReadAreNotGuessed() throws Exception {
        Map<String, Object> unread = attributes("AZURE_AI_ACCOUNTS", resource("r", "{}", "{}"), RoleEvidence.NONE);
        for (String key : List.of("localAuthEnabled", "customerManagedKey", "diagnosticLoggingEnabled")) assertNull(unread.get(key), key);
        Map<String, Object> read = attributes("AZURE_AI_ACCOUNTS", resource("r", "{\"x\":1}", "{}"), RoleEvidence.NONE);
        assertEquals(true, read.get("localAuthEnabled"));
        assertEquals(false, read.get("customerManagedKey"));
        assertNull(attributes("AZURE_RAI_POLICIES", resource("r", "{\"x\":1}", "{}"), RoleEvidence.NONE).get("raiFilterCount"));
        assertEquals(0, attributes("AZURE_RAI_POLICIES", resource("r", "{\"contentFilters\":[]}", "{}"), RoleEvidence.NONE).get("raiFilterCount"));
    }

    @Test
    void loggingIsOffOnlyWhenEveryLogSettingWasRead() throws Exception {
        AzureResource account = resource("r", "{\"x\":1}", "{}");
        AzureResource on = resource("r/s", "{\"logs\":[{\"enabled\":true}],\"marketplacePartnerId\":\"p\"}", "{}").withParentId("r");
        var denied = Map.of("AZURE_DIAGNOSTIC_SETTINGS", new AzureAiManagementClient.AzureApiFailure("denied", "denied", false, 403));
        assertEquals(false, logging(account, List.of(), Map.of(), true));
        assertEquals(true, logging(account, List.of(on), Map.of(), true));
        assertNull(logging(account, List.of(), denied, true));
        assertEquals(true, logging(account, List.of(on), denied, true));
        assertNull(logging(account, List.of(), Map.of(), false));
    }

    private Object logging(AzureResource account, List<AzureResource> settings,
                           Map<String, AzureAiManagementClient.AzureApiFailure> failures, boolean asked) {
        Map<String, Object> values = ReflectionTestUtils.invokeMethod(service, "attributes", account, "AZURE_AI_ACCOUNTS",
                new DiscoverySnapshot(Map.of("AZURE_DIAGNOSTIC_SETTINGS", settings), failures, RoleEvidence.NONE, asked));
        return values.get("diagnosticLoggingEnabled");
    }

    @Test
    void storageBehindFoundryAndMachineLearningIsLinked() throws Exception {
        String id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourcegroups/rg/providers/microsoft.storage/storageaccounts/docs";
        Map<String, List<AzureResource>> resources = Map.of("AZURE_STORAGE_ACCOUNTS", List.of(resource(id, "{\"allowBlobPublicAccess\":true}", "{}")),
                "AZURE_FOUNDRY_CONNECTIONS", List.of(resource("conn", "{\"category\":\"AzureStorageAccount\",\"metadata\":{\"ResourceId\":\"" + id + "\"}}", "{}")),
                "AZURE_ML_WORKSPACES", List.of(resource("ml", "{\"storageAccount\":\"" + id.toUpperCase(java.util.Locale.ROOT) + "\"}", "{}")));
        Object payload = ReflectionTestUtils.invokeMethod(service, "payload", "AZURE_STORAGE_ACCOUNTS", "eastus",
                new DiscoverySnapshot(resources, Map.of()), Map.of(), null, null);
        List<?> relationships = ReflectionTestUtils.invokeMethod(payload, "relationships");
        assertEquals(2, relationships.size());
        List<ArtifactObservation> artifacts = ReflectionTestUtils.invokeMethod(payload, "artifacts");
        assertEquals(1, artifacts.stream().filter(item -> "AZURE_STORAGE_ACCOUNTS".equals(item.nativeKind())).count());
    }

    @Test
    void rolesAreReadForAiIdentitiesOnly() throws Exception {
        DiscoverySnapshot snapshot = discover(200, 200);
        assertEquals(Set.of(PRINCIPAL), snapshot.roles().access().keySet());
        assertTrue(snapshot.roles().access().get(PRINCIPAL).canElevate());
        Map<String, Object> identity = attributes("AZURE_IDENTITY", resource("azure-identity:" + PRINCIPAL, "{}", "{}"), snapshot.roles());
        assertEquals(true, identity.get("aiRuntimeRole"));
        assertEquals(true, identity.get("canElevateAccess"));
        assertEquals(List.of(ACCOUNT), identity.get("privilegedRoleScopes"));
        assertFalse(attributes("AZURE_IDENTITY", resource("azure-identity:someone-else", "{}", "{}"), snapshot.roles()).containsKey("aiRuntimeRole"));

        // Denied: the identity is still named as an AI identity, but nothing is claimed about its roles.
        for (DiscoverySnapshot denied : List.of(discover(403, 200), discover(200, 403))) {
            assertTrue(denied.failures().containsKey("AZURE_RBAC_GLOBAL"));
            Map<String, Object> unread = attributes("AZURE_IDENTITY", resource("azure-identity:" + PRINCIPAL, "{}", "{}"), denied.roles());
            assertEquals(true, unread.get("aiRuntimeRole"));
            assertTrue(unread.containsKey("canElevateAccess"));
            assertNull(unread.get("canElevateAccess"));
            assertTrue(unread.containsKey("privilegedRoleScopes"));
            assertNull(unread.get("privilegedRoleScopes"));
        }
    }

    @Test
    void onlyAssignmentsOnAnAiResourceAreMarked() throws Exception {
        DiscoverySnapshot snapshot = discover(200, 200);
        for (String[] expected : List.of(new String[] {ACCOUNT, "true"}, new String[] {ACCOUNT + "/projects/p", "true"},
                new String[] {ACCOUNT + "2", null}, new String[] {"/subscriptions/sub", null})) {
            AzureResource assignment = resource("ra", "{\"scope\":\"" + expected[0] + "\",\"principalType\":\"User\",\"roleDefinitionId\":\"/x/owner\"}", "{}");
            Map<String, Object> values = ReflectionTestUtils.invokeMethod(service, "attributes", assignment, "AZURE_RBAC_GLOBAL", snapshot);
            assertNotNull(values);
            assertEquals(expected[1] == null ? null : Boolean.TRUE, values.get("aiResourceAssignment"), expected[0]);
            assertEquals(expected[1] == null ? null : Boolean.TRUE, values.get("privilegedRole"), expected[0]);
        }
    }

    private DiscoverySnapshot discover(int definitionStatus, int assignedStatus) throws Exception {
        AzureAiManagementClient client = new AzureAiManagementClient(mapper, new AzurePolicyPermissionMatrix());
        CheckedHttpTransport http = mock(CheckedHttpTransport.class);
        ReflectionTestUtils.setField(client, "http", http);
        String account = "{\"id\":\"" + ACCOUNT + "\",\"name\":\"a\",\"type\":\"Microsoft.CognitiveServices/accounts\",\"location\":\"eastus\","
                + "\"identity\":{\"type\":\"SystemAssigned\",\"principalId\":\"" + PRINCIPAL + "\"},\"properties\":{\"x\":1}}";
        String assigned = "{\"value\":[{\"id\":\"/ra\",\"name\":\"ra\",\"type\":\"t\",\"properties\":{\"scope\":\"" + ACCOUNT
                + "\",\"principalId\":\"" + PRINCIPAL + "\",\"roleDefinitionId\":\"/x/owner\"}}]}";
        when(http.sendString(any(HttpRequest.class), anyInt())).thenAnswer(call -> {
            HttpRequest request = call.getArgument(0);
            assertEquals("GET", request.method());
            String path = request.uri().getPath();
            int status = 200;
            String body;
            if (path.endsWith("/resources")) body = "{\"value\":[" + account + "]}";
            else if (path.endsWith("/roleDefinitions")) {
                status = definitionStatus;
                body = "{\"value\":[{\"id\":\"/subscriptions/sub/providers/x/owner\",\"properties\":{\"type\":\"BuiltInRole\",\"permissions\":[{\"actions\":[\"*\"],\"notActions\":[]}]}}]}";
            } else if (path.endsWith("/roleAssignments")) {
                boolean filtered = request.uri().getQuery().contains("assignedTo('" + PRINCIPAL + "')");
                status = filtered ? assignedStatus : 200;
                body = assigned;
            } else body = account;
            return new CheckedHttpTransport.Response<>(status, HttpHeaders.of(Map.of(), (a, b) -> true), status == 200 ? body : "{}");
        });
        return client.discover(request -> Mono.just(new AccessToken("test-only", OffsetDateTime.now().plusHours(1))), "sub",
                Set.of("AZURE_AI_ACCOUNTS", "AZURE_RBAC_GLOBAL"), false);
    }

    private Boolean open(String family, String properties) throws Exception {
        return AzureAiDiscoveryService.openToInternet(resource("r", properties, "{}"), family);
    }

    private Object login(String source, String service, String identity) throws Exception {
        AzureResource search = resource("svc", service, identity);
        AzureResource data = resource("ds", source, "{}").withParentId("svc");
        Map<String, Object> values = ReflectionTestUtils.invokeMethod(this.service, "attributes", data, "AZURE_SEARCH_DATA_SOURCES",
                new DiscoverySnapshot(Map.of("AZURE_SEARCH_SERVICES", List.of(search)), Map.of()));
        return values.get("dataSourceKeyLogin");
    }

    @Test
    void anMlEndpointRoutesTrafficOnlyWhenADeploymentHasWeight() throws Exception {
        RoleEvidence none = new RoleEvidence(Map.of(), Map.of());
        assertEquals(true, attributes("AZURE_ML_ENDPOINTS", resource("e", "{\"traffic\":{\"blue\":90,\"green\":10}}", "{}"), none)
                .get("routesTraffic"));
        assertEquals(false, attributes("AZURE_ML_ENDPOINTS", resource("e", "{\"traffic\":{\"blue\":0}}", "{}"), none)
                .get("routesTraffic"));
        assertEquals(false, attributes("AZURE_ML_ENDPOINTS", resource("e", "{\"authMode\":\"aadToken\",\"traffic\":{}}", "{}"), none)
                .get("routesTraffic"));
        // A denied read returns no settings, so nothing is known about traffic.
        assertNull(attributes("AZURE_ML_ENDPOINTS", resource("e", "{}", "{}"), none).get("routesTraffic"));
    }

    @Test
    void workspaceSearchAndDeploymentSettingsReachTheirResources() throws Exception {
        RoleEvidence none = new RoleEvidence(Map.of(), Map.of());
        assertEquals(false, attributes("AZURE_ML_WORKSPACES", resource("w",
                "{\"managedNetwork\":{\"isolationMode\":\"Disabled\"}}", "{}"), none).get("azureMlManagedNetworkEnabled"));
        assertEquals(true, attributes("AZURE_ML_WORKSPACES", resource("w",
                "{\"managedNetwork\":{\"isolationMode\":\"AllowInternetOutbound\"}}", "{}"), none).get("azureMlManagedNetworkEnabled"));
        assertNull(attributes("AZURE_ML_WORKSPACES", resource("w", "{}", "{}"), none).get("azureMlManagedNetworkEnabled"));
        Map<String, Object> search = attributes("AZURE_SEARCH_SERVICES", resource("s",
                "{\"encryptionWithCmk\":{\"enforcement\":\"Disabled\"},\"sharedPrivateLinkResources\":[]}", "{}"), none);
        assertEquals(false, search.get("encryptionCustomerManagedKey"));
        assertEquals(false, search.get("outboundSharedPrivateLinkConfigured"));

        AzureResource workspace = resource("w", "{\"managedNetwork\":{\"isolationMode\":\"AllowOnlyApprovedOutbound\"}}", "{}");
        AzureResource endpoint = resource("e", "{\"authMode\":\"aadToken\"}", "{}").withParentId("w");
        AzureResource deployment = resource("d", "{\"egressPublicNetworkAccess\":\"Enabled\"}", "{}").withParentId("e");
        Map<String, Object> restricted = ReflectionTestUtils.invokeMethod(service, "attributes", deployment, "AZURE_ML_DEPLOYMENTS",
                new DiscoverySnapshot(Map.of("AZURE_ML_WORKSPACES", List.of(workspace), "AZURE_ML_ENDPOINTS", List.of(endpoint)),
                        Map.of(), none));
        assertEquals(true, restricted.get("azureMlOutboundEgressRestricted"), "The workspace's approved-outbound network decides");
        assertNull(attributes("AZURE_ML_DEPLOYMENTS", deployment, none).get("azureMlOutboundEgressRestricted"),
                "Without its workspace an enabled flag proves nothing");
    }

    private static Object tool(String type, AzureResource connection) {
        return AzureAiDiscoveryService.mcpServerSettings("https://mcp.example.com", type, connection).get("foundryAuthAuthoritative");
    }

    private Map<String, Object> attributes(String family, AzureResource resource, RoleEvidence roles) {
        return ReflectionTestUtils.invokeMethod(service, "attributes", resource, family,
                new DiscoverySnapshot(Map.of(), Map.of(), roles));
    }

    private AzureResource resource(String id, String properties, String identity) throws Exception {
        JsonNode empty = mapper.createObjectNode();
        return new AzureResource(id, id, id, "t", "k", "eastus", "sub", "rg", mapper.readTree(identity),
                mapper.readTree(properties), empty, Map.of(), null);
    }
}
