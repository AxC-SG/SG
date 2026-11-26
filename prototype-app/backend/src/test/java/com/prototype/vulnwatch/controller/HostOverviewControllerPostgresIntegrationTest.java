package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Ci;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.SoftwareInstance;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.CiRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.SoftwareInstanceRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@PostgresControllerIntegrationTest
class HostOverviewControllerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("host_overview_controller");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private AssetRepository assets;
    @Autowired private CiRepository cis;
    @Autowired private SoftwareInstanceRepository software;
    @Autowired private FindingRepository findings;
    @Autowired private VulnerabilityRepository vulnerabilities;

    private record Signal(String operatingSystem, long openFindingCount) {}

    @Test
    void returnsOneSignalPerHostOfThisTenantOnly() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        // The first package by name that names an operating system decides, so a later "windows-*" package
        // does not relabel an Ubuntu host.
        Asset linux = asset(tenant, AssetType.HOST);
        Ci linuxCi = ci(tenant, linux);
        software(tenant, linuxCi, "base-files", "Ubuntu");
        software(tenant, linuxCi, "windows-release", "npm");
        finding(tenant, linux, FindingStatus.OPEN);
        finding(tenant, linux, FindingStatus.SUPPRESSED);
        finding(tenant, linux, FindingStatus.RESOLVED);
        // Words in neighbouring fields must not combine into a match ("... mac" + "os ...").
        Asset split = asset(tenant, AssetType.HOST);
        software(tenant, ci(tenant, split), "iMac", "OS Tools Ltd");
        Asset bare = asset(tenant, AssetType.HOST);
        Asset application = asset(tenant, AssetType.APPLICATION);

        String slug = "host-overview-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant other = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(other);
        Tenant resolved = tenantService.resolveTenantUuid(other.getId());
        Asset foreign;
        TenantContext.setCurrentTenantId(resolved.getId());
        TenantContext.setCurrentSchemaName(resolved.getSchemaName());
        try {
            foreign = asset(resolved, AssetType.HOST);
        } finally {
            TenantContext.clear();
        }

        Map<UUID, Signal> result = signals();

        assertThat(result.get(linux.getId())).isEqualTo(new Signal("Ubuntu", 2));
        assertThat(result.get(split.getId())).isEqualTo(new Signal("Unknown", 0));
        assertThat(result.get(bare.getId())).isEqualTo(new Signal("Unknown", 0));
        assertThat(result).doesNotContainKeys(application.getId(), foreign.getId());
    }

    @Test
    void rejectsAnUnauthenticatedRequest() throws Exception {
        mvc.perform(get("/api/assets/hosts/overview")).andExpect(status().isUnauthorized());
    }

    private Map<UUID, Signal> signals() throws Exception {
        JsonNode body = json.readTree(mvc.perform(authedGet("/api/assets/hosts/overview"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        Map<UUID, Signal> result = new HashMap<>();
        body.forEach(row -> result.put(UUID.fromString(row.path("assetId").asText()),
                new Signal(row.path("operatingSystem").asText(), row.path("openFindingCount").asLong())));
        return result;
    }

    private Asset asset(Tenant tenant, AssetType type) {
        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setType(type);
        String name = "overview-" + UUID.randomUUID();
        asset.setName(name);
        asset.setIdentifier(name);
        return assets.save(asset);
    }

    private Ci ci(Tenant tenant, Asset asset) {
        Ci ci = new Ci();
        ci.setTenant(tenant);
        ci.setAsset(asset);
        ci.setSysId(asset.getIdentifier());
        ci.setDisplayName(asset.getName());
        return cis.save(ci);
    }

    private void software(Tenant tenant, Ci ci, String displayName, String publisher) {
        SoftwareInstance instance = new SoftwareInstance();
        instance.setTenant(tenant);
        instance.setCi(ci);
        instance.setDisplayName(displayName);
        instance.setPublisher(publisher);
        instance.setNormalizedProduct(displayName.toLowerCase(java.util.Locale.ROOT));
        instance.setSourceSystem("host-overview-it");
        software.save(instance);
    }

    private void finding(Tenant tenant, Asset asset, FindingStatus status) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 8));
        vulnerability.setSource(VulnerabilitySource.NVD);
        vulnerability.setTitle("Host overview test CVE");
        vulnerability.setSeverity("HIGH");
        vulnerability.setCvssScore(8.0);
        vulnerability.setLastModifiedAt(Instant.now());
        Finding finding = new Finding();
        finding.setTenant(tenant);
        finding.setAsset(asset);
        finding.setVulnerability(vulnerabilities.save(vulnerability));
        finding.setStatus(status);
        finding.setRiskScore(5.0);
        finding.setMatchedBy("host-overview-it");
        findings.save(finding);
    }
}
