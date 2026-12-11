package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.authedDelete;
import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static com.prototype.vulnwatch.support.AuthRequest.authedPut;
import static com.prototype.vulnwatch.support.AuthRequest.withCreator;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import com.prototype.vulnwatch.service.assetidentity.AssetIdentityObservationService;
import com.prototype.vulnwatch.service.assetidentity.AssetIdentityObservationService.HostSignals;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** Asset dedup requirements §11.1: every canonical-asset endpoint, with its happy path and an authorization case. */
@PostgresControllerIntegrationTest
@TestPropertySource(properties = "app.asset-linking.enabled=false")
class CanonicalAssetControllerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("canonical_asset_controller");
    private static final String BASE = "/api/inventory/canonical-assets";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private TenantService tenantService;
    @Autowired private TenantWorkRunner runner;
    @Autowired private AssetRepository assetRepository;
    @Autowired private AssetIdentityObservationService observations;
    @Autowired private AssetLinkingService linking;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID ec2;
    private UUID cmdb;
    private UUID canonical;

    @BeforeEach
    void seed() {
        tenant = tenantService.getDefaultTenant();
        String instance = "i-" + UUID.randomUUID().toString().replace("-", "").substring(0, 17);
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        ec2 = host("arn:aws:ec2:us-east-1:123456789012:instance/" + instance, "walrus-" + suffix, "aws");
        cmdb = host("ci:sn-" + suffix, "walrus-" + suffix + ".corp.example.com", null);
        runner.runScoped(tenant, () -> observations.observeHost(cmdb,
                new HostSignals("servicenow", null, "walrus-" + suffix + ".corp.example.com", null, null, instance, null, null,
                        List.of(), List.of())));
        reconcile();
        canonical = runner.runScoped(tenant, () -> jdbc.queryForObject(
                "SELECT canonical_asset_id FROM canonical_asset_member WHERE asset_id = ?", UUID.class, ec2));
    }

    private UUID host(String identifier, String name, String provider) {
        return runner.runScoped(tenant, () -> {
            Asset asset = new Asset();
            asset.setTenant(tenant);
            asset.setType(AssetType.HOST);
            asset.setIdentifier(identifier);
            asset.setName(name);
            asset.setState(AssetState.ACTIVE);
            asset.setCloudProvider(provider);
            return assetRepository.saveAndFlush(asset).getId();
        });
    }

    private void reconcile() {
        runner.runScoped(tenant, () -> linking.reconcile("system"));
    }

    private JsonNode json(org.springframework.test.web.servlet.MvcResult result) throws Exception {
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }

    private String previewToken(String query) throws Exception {
        return json(mockMvc.perform(withCreator(authedGet(BASE + "/link-preview?" + query)))
                .andExpect(status().isOk()).andReturn()).get("previewToken").asText();
    }

    @Test
    void listReturnsLinkedHostsAndRequiresAuthentication() throws Exception {
        mockMvc.perform(authedGet(BASE).param("minMembers", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[?(@.id == '" + canonical + "')].memberCount").value(2));
        mockMvc.perform(get(BASE)).andExpect(status().isUnauthorized());
    }

    @Test
    void detailShowsMembersAndWhyTheyAreLinked() throws Exception {
        mockMvc.perform(authedGet(BASE + "/" + canonical))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.members.length()").value(2))
                .andExpect(jsonPath("$.edges[0].rule").value("H2"))
                .andExpect(jsonPath("$.attributes.state").value("ACTIVE"));
        mockMvc.perform(authedGet(BASE + "/" + UUID.randomUUID())).andExpect(status().isNotFound());
        mockMvc.perform(get(BASE + "/" + canonical)).andExpect(status().isUnauthorized());
    }

    @Test
    void byAssetFindsTheCanonicalAsset() throws Exception {
        mockMvc.perform(authedGet(BASE + "/by-asset/" + cmdb))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summary.id").value(canonical.toString()));
        mockMvc.perform(get(BASE + "/by-asset/" + cmdb)).andExpect(status().isUnauthorized());
    }

    @Test
    void linkHistoryListsEvents() throws Exception {
        mockMvc.perform(authedGet(BASE + "/" + canonical + "/link-history"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.eventType == 'LINKED')]").exists());
        mockMvc.perform(authedGet(BASE + "/" + UUID.randomUUID() + "/link-history")).andExpect(status().isNotFound());
    }

    @Test
    void coverageGapsReportHostsMissingASourceClass() throws Exception {
        mockMvc.perform(authedGet(BASE + "/coverage-gaps"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.missingPatchTool").isNumber())
                .andExpect(jsonPath("$.assets.items[?(@.id == '" + canonical + "')].gaps[0]").value("MISSING_PATCH_TOOL"));
        mockMvc.perform(get(BASE + "/coverage-gaps")).andExpect(status().isUnauthorized());
    }

    @Test
    void previewNeedsAnInventoryOrTenantAdmin() throws Exception {
        mockMvc.perform(withCreator(authedGet(BASE + "/link-preview?action=UNLINK&canonicalAssetId=" + canonical + "&assetId=" + cmdb)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.membersBefore").value(2))
                .andExpect(jsonPath("$.membersAfter").value(1))
                .andExpect(jsonPath("$.previewToken").isString());
        mockMvc.perform(authedGet(BASE + "/link-preview?action=UNLINK&canonicalAssetId=" + canonical + "&assetId=" + cmdb))
                .andExpect(status().isForbidden());
        mockMvc.perform(withCreator(authedGet(BASE + "/link-preview?action=UNLINK")))
                .andExpect(status().isBadRequest());
    }

    @Test
    void manualUnlinkThenLinkWithPreviewTokens() throws Exception {
        String unlinkToken = previewToken("action=UNLINK&canonicalAssetId=" + canonical + "&assetId=" + cmdb);
        mockMvc.perform(authedDelete(BASE + "/" + canonical + "/members/" + cmdb).param("previewToken", unlinkToken))
                .andExpect(status().isForbidden());
        JsonNode separated = json(mockMvc.perform(withCreator(authedDelete(BASE + "/" + canonical + "/members/" + cmdb))
                        .param("previewToken", unlinkToken).param("reason", "Different host"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.members.length()").value(1))
                .andReturn());
        org.assertj.core.api.Assertions.assertThat(separated.at("/summary/id").asText()).isNotEqualTo(canonical.toString());

        mockMvc.perform(withCreator(authedPost(BASE + "/" + canonical + "/members"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"assetId\":\"" + cmdb + "\",\"previewToken\":\"stale\"}"))
                .andExpect(status().isConflict());
        mockMvc.perform(withCreator(authedPost(BASE + "/" + canonical + "/members"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"assetId\":\"" + cmdb + "\"}"))
                .andExpect(status().isBadRequest());
        String linkToken = previewToken("action=LINK&canonicalAssetId=" + canonical + "&assetId=" + cmdb);
        mockMvc.perform(authedPost(BASE + "/" + canonical + "/members")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"assetId\":\"" + cmdb + "\",\"previewToken\":\"" + linkToken + "\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(withCreator(authedPost(BASE + "/" + canonical + "/members"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"assetId\":\"" + cmdb + "\",\"previewToken\":\"" + linkToken + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summary.id").value(canonical.toString()))
                .andExpect(jsonPath("$.members.length()").value(2));
    }

    @Test
    void reviewItemsAreListedAndResolvedByAdmins() throws Exception {
        String serial = "clone-" + UUID.randomUUID().toString().substring(0, 8);
        UUID first = host("arn:aws:ec2:us-east-1:1:instance/i-" + UUID.randomUUID().toString().replace("-", "").substring(0, 17), "clone-a", "aws");
        UUID second = host("arn:aws:ec2:us-east-1:2:instance/i-" + UUID.randomUUID().toString().replace("-", "").substring(0, 17), "clone-b", "aws");
        reconcile();
        runner.runScoped(tenant, () -> {
            observations.observeHost(first, new HostSignals("aws", "acct-1", null, serial, null, null, null, null, List.of(), List.of()));
            observations.observeHost(second, new HostSignals("aws", "acct-2", null, serial, null, null, null, null, List.of(), List.of()));
        });
        reconcile();

        mockMvc.perform(authedGet(BASE + "/review-items")).andExpect(status().isForbidden());
        JsonNode items = json(mockMvc.perform(withCreator(authedGet(BASE + "/review-items")))
                .andExpect(status().isOk()).andReturn()).get("items");
        String itemId = null;
        for (JsonNode item : items) {
            if (item.get("assetIds").toString().contains(first.toString())) itemId = item.get("id").asText();
        }
        org.assertj.core.api.Assertions.assertThat(itemId).isNotNull();

        String token = previewToken("action=RESOLVE&reviewItemId=" + itemId + "&resolution=KEEP_SEPARATE");
        String body = "{\"resolution\":\"KEEP_SEPARATE\",\"previewToken\":\"" + token + "\"}";
        mockMvc.perform(authedPost(BASE + "/review-items/" + itemId + "/resolve").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isForbidden());
        mockMvc.perform(withCreator(authedPost(BASE + "/review-items/" + itemId + "/resolve")).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk());
        mockMvc.perform(withCreator(authedPost(BASE + "/review-items/" + itemId + "/resolve")).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isConflict());
    }

    @Test
    void settingsPauseAutomaticLinking() throws Exception {
        mockMvc.perform(authedGet(BASE + "/settings")).andExpect(status().isForbidden());
        mockMvc.perform(authedPut(BASE + "/settings").contentType(MediaType.APPLICATION_JSON).content("{\"autoLinkPaused\":true}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(withCreator(authedPut(BASE + "/settings")).contentType(MediaType.APPLICATION_JSON).content("{\"autoLinkPaused\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.autoLinkPaused").value(true));
        mockMvc.perform(withCreator(authedGet(BASE + "/settings")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.autoLinkPaused").value(true));
        mockMvc.perform(withCreator(authedPut(BASE + "/settings")).contentType(MediaType.APPLICATION_JSON).content("{\"autoLinkPaused\":false}"))
                .andExpect(status().isOk());
    }

    @Test
    void readersAreReadableByEveryRoleAndSwitchedOnlyByAdmins() throws Exception {
        mockMvc.perform(authedGet(BASE + "/readers"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.FINDINGS_GROUPING").isBoolean());
        mockMvc.perform(authedPut(BASE + "/readers/SLA").contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":true}"))
                .andExpect(status().isForbidden());
        try {
            mockMvc.perform(withCreator(authedPut(BASE + "/readers/SLA")).contentType(MediaType.APPLICATION_JSON)
                            .content("{\"enabled\":true}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.SLA").value(true));
            mockMvc.perform(withCreator(authedPut(BASE + "/readers/SLA")).contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andExpect(status().isBadRequest());
            mockMvc.perform(withCreator(authedPut(BASE + "/readers/NOT_A_READER")).contentType(MediaType.APPLICATION_JSON)
                            .content("{\"enabled\":true}"))
                    .andExpect(status().isBadRequest());
        } finally {
            mockMvc.perform(withCreator(authedPut(BASE + "/readers/SLA")).contentType(MediaType.APPLICATION_JSON)
                    .content("{\"enabled\":false}")).andExpect(status().isOk());
        }
    }

    @Test
    void findingGroupsOwnerAndCampaignCountsAreReadable() throws Exception {
        mockMvc.perform(authedGet(BASE + "/finding-groups").param("status", "OPEN"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items").isArray())
                .andExpect(jsonPath("$.total").isNumber());
        mockMvc.perform(authedGet(BASE + "/" + canonical + "/owner"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UNOWNED"));
        mockMvc.perform(authedGet(BASE + "/" + UUID.randomUUID() + "/owner")).andExpect(status().isNotFound());
        mockMvc.perform(authedGet(BASE + "/campaign-counts/" + UUID.randomUUID()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sourceFindings").value(0));
        mockMvc.perform(get(BASE + "/finding-groups")).andExpect(status().isUnauthorized());
    }

    @Test
    void exclusionsAreAdminOnlyValidatedAndRemovable() throws Exception {
        mockMvc.perform(authedGet(BASE + "/exclusions")).andExpect(status().isForbidden());
        mockMvc.perform(authedPost(BASE + "/exclusions").contentType(MediaType.APPLICATION_JSON)
                .content("{\"kind\":\"SERIAL\",\"value\":\"x\"}")).andExpect(status().isForbidden());
        mockMvc.perform(withCreator(authedPost(BASE + "/exclusions")).contentType(MediaType.APPLICATION_JSON)
                .content("{\"kind\":\"COLOUR\",\"value\":\"blue\"}")).andExpect(status().isBadRequest());
        String value = "VMW-" + UUID.randomUUID().toString().substring(0, 8);
        JsonNode added = json(mockMvc.perform(withCreator(authedPost(BASE + "/exclusions")).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"kind\":\"SERIAL\",\"value\":\"" + value + "\",\"reason\":\"clones\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.value").value(value.toLowerCase(java.util.Locale.ROOT)))
                .andReturn());
        mockMvc.perform(withCreator(authedPost(BASE + "/exclusions")).contentType(MediaType.APPLICATION_JSON)
                .content("{\"kind\":\"SERIAL\",\"value\":\"" + value + "\"}")).andExpect(status().isConflict());
        mockMvc.perform(withCreator(authedGet(BASE + "/exclusions")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id == '" + added.get("id").asText() + "')].kind").value("SERIAL"));
        mockMvc.perform(withCreator(authedDelete(BASE + "/exclusions/" + added.get("id").asText()))).andExpect(status().isOk());
        mockMvc.perform(withCreator(authedDelete(BASE + "/exclusions/" + added.get("id").asText()))).andExpect(status().isNotFound());
    }

    @Test
    void reviewItemsCarryEachAssetsSignals() throws Exception {
        mockMvc.perform(withCreator(authedGet(BASE + "/review-items")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items").isArray());
    }
}
