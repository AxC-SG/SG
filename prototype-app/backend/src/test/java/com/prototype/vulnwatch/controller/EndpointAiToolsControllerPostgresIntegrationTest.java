package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.BusinessCriticality;
import com.prototype.vulnwatch.domain.Ci;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.CiRepository;
import com.prototype.vulnwatch.service.CmdbIngestionService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import com.prototype.vulnwatch.service.assetidentity.AssetIdentityObservationService;
import com.prototype.vulnwatch.service.assetidentity.AssetIdentityObservationService.HostSignals;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * AI tools on endpoints: catalogued AI applications from several host-software sources, counted per machine
 * (canonical asset), with each machine's most recently observed version; package components that share a name
 * are not counted, and attaching a source's software to a known host leaves that host's details alone.
 */
@PostgresControllerIntegrationTest
@TestPropertySource(properties = "app.asset-linking.enabled=false")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class EndpointAiToolsControllerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("endpoint_ai_tools_controller");
    private static final String BASE = "/api/inventory/ai-tools";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private TenantService tenantService;
    @Autowired private TenantWorkRunner runner;
    @Autowired private AssetRepository assetRepository;
    @Autowired private CiRepository ciRepository;
    @Autowired private CmdbIngestionService cmdbIngestion;
    @Autowired private AssetIdentityObservationService observations;
    @Autowired private AssetLinkingService linking;

    private Tenant tenant;
    private String suffix;
    private UUID serviceNowHost;

    @BeforeAll
    void seed() {
        tenant = tenantService.getDefaultTenant();
        suffix = UUID.randomUUID().toString().substring(0, 8);
        String serial = "SN-" + suffix.toUpperCase();
        // One laptop reported by ServiceNow and by Intune (shared serial), plus a second laptop only Intune sees.
        Ci serviceNow = host("ci:sn-" + suffix, "dev-laptop-" + suffix, "production", BusinessCriticality.HIGH);
        Ci intune = host("patch-device:intune:" + suffix, "DEV-LAPTOP-" + suffix, null, BusinessCriticality.MEDIUM);
        Ci other = host("patch-device:intune:other-" + suffix, "design-mac-" + suffix, null, BusinessCriticality.MEDIUM);
        serviceNowHost = serviceNow.getAsset().getId();
        runner.runScoped(tenant, () -> {
            observations.observeHost(serviceNow.getAsset().getId(), HostSignals.of("servicenow", "dev-laptop-" + suffix, serial));
            observations.observeHost(intune.getAsset().getId(), HostSignals.of("intune", "DEV-LAPTOP-" + suffix, serial));
            return null;
        });
        runner.runScoped(tenant, () -> linking.reconcile("system"));

        ingest("servicenow", Map.of(serviceNow, List.of(app("Cursor (User)", "Anysphere", "0.41.0"))));
        ingest("intune", Map.of(
                intune, List.of(app("Cursor (User)", "Anysphere", "0.42.3"), app("7-Zip 23.01 (x64)", "Igor Pavlov", "23.01")),
                other, List.of(app("Cursor", "Anysphere", "0.42.3"), app("Claude", "Anthropic, PBC", "0.9.2"))));
    }

    private Ci host(String identifier, String name, String environment, BusinessCriticality criticality) {
        return runner.runScoped(tenant, () -> {
            Asset asset = new Asset();
            asset.setTenant(tenant);
            asset.setType(AssetType.HOST);
            asset.setIdentifier(identifier);
            asset.setName(name);
            asset.setState(AssetState.ACTIVE);
            asset.setEnvironment(environment);
            asset.setBusinessCriticality(criticality);
            asset.setSupportGroup(environment == null ? null : "Endpoint Engineering");
            Asset saved = assetRepository.saveAndFlush(asset);
            Ci ci = new Ci();
            ci.setTenant(tenant);
            ci.setAsset(saved);
            ci.setSysId(identifier);
            ci.setDisplayName(name);
            ci.touch();
            return ciRepository.saveAndFlush(ci);
        });
    }

    private static Map<String, String> app(String name, String publisher, String version) {
        return Map.of("display_name", name, "publisher", publisher, "version", version);
    }

    private void ingest(String source, Map<Ci, List<Map<String, String>>> rows) {
        runner.runScoped(tenant, () -> cmdbIngestion.ingestRowsForKnownHosts(tenant, source, rows,
                new CmdbIngestionService.HostInventorySourceDescriptor(source + "-installed-software",
                        source + "-installed-software", source, null, null, "application/json", null)));
    }

    @Test
    void countsEachMachineOnceWithItsCurrentVersionAndEverySource() throws Exception {
        mockMvc.perform(authedGet(BASE))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tools[?(@.key == 'cursor')].machineCount").value(2))
                .andExpect(jsonPath("$.tools[?(@.key == 'cursor')].name").value("Cursor"))
                .andExpect(jsonPath("$.tools[?(@.key == 'cursor')].aiSoftwareClass").value("CODING_AGENT"))
                .andExpect(jsonPath("$.tools[?(@.key == 'cursor')].versions[0].version").value("0.42.3"))
                .andExpect(jsonPath("$.tools[?(@.key == 'cursor')].versions[0].machineCount").value(2))
                .andExpect(jsonPath("$.tools[?(@.key == 'claude')].machineCount").value(1))
                .andExpect(jsonPath("$.tools[?(@.key == '7_zip')]").isEmpty())
                .andExpect(jsonPath("$.sources").value(org.hamcrest.Matchers.hasItems("intune", "servicenow")))
                .andExpect(jsonPath("$.coverageNote").value(org.hamcrest.Matchers.containsString("Command-line installs")));
    }

    @Test
    void machinesListShowsLinkedSourcesAsEvidence() throws Exception {
        mockMvc.perform(authedGet(BASE + "/cursor/machines"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.machines.length()").value(2))
                .andExpect(jsonPath("$.machines[?(@.reportingHosts == 2)].sources[0]").value("intune"))
                .andExpect(jsonPath("$.machines[?(@.reportingHosts == 2)].sources[1]").value("servicenow"))
                .andExpect(jsonPath("$.machines[?(@.reportingHosts == 2)].version").value("0.42.3"))
                .andExpect(jsonPath("$.machines[?(@.reportingHosts == 1)].sources[0]").value("intune"));
    }

    @Test
    void regularInventoryStillListsAiSoftwareWithItsAiLabel() throws Exception {
        mockMvc.perform(authedGet("/api/inventory/components").param("query", suffix).param("size", "50"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[?(@.packageName == 'cursor')]").isNotEmpty())
                .andExpect(jsonPath("$.items[?(@.packageName == '7_zip')]").isNotEmpty())
                .andExpect(jsonPath("$.items[?(@.packageName == 'cursor')].aiSoftwareClass")
                        .value(org.hamcrest.Matchers.everyItem(org.hamcrest.Matchers.is("CODING_AGENT"))))
                .andExpect(jsonPath("$.items[?(@.packageName == 'cursor')].aiEndpointToolKey")
                        .value(org.hamcrest.Matchers.everyItem(org.hamcrest.Matchers.is("cursor"))))
                .andExpect(jsonPath("$.items[?(@.packageName == '7_zip')].aiSoftwareClass")
                        .value(org.hamcrest.Matchers.everyItem(org.hamcrest.Matchers.nullValue())));
        mockMvc.perform(authedGet("/api/inventory/software-identities").param("query", "cursor"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[?(@.product == 'cursor')]").isNotEmpty())
                .andExpect(jsonPath("$.content[?(@.product == 'cursor')].aiSoftwareClass")
                        .value(org.hamcrest.Matchers.everyItem(org.hamcrest.Matchers.is("CODING_AGENT"))));
    }

    @Test
    void attachingSoftwareLeavesTheHostDetailsAsTheirSourceSetThem() {
        Asset host = runner.runScoped(tenant, () -> assetRepository.findById(serviceNowHost).orElseThrow());
        assertThat(host.getName()).isEqualTo("dev-laptop-" + suffix);
        assertThat(host.getEnvironment()).isEqualTo("production");
        assertThat(host.getBusinessCriticality()).isEqualTo(BusinessCriticality.HIGH);
        assertThat(host.getSupportGroup()).isEqualTo("Endpoint Engineering");
    }

    @Test
    void unknownToolsAreNotFoundAndAuthenticationIsRequired() throws Exception {
        mockMvc.perform(authedGet(BASE + "/7_zip/machines")).andExpect(status().isNotFound());
        mockMvc.perform(authedGet(BASE + "/windsurf/machines")).andExpect(status().isNotFound());
        mockMvc.perform(get(BASE)).andExpect(status().isUnauthorized());
    }
}
