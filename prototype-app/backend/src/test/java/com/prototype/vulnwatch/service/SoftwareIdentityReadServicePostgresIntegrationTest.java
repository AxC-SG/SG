package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.InventoryComponentStatus;
import com.prototype.vulnwatch.domain.SbomFormat;
import com.prototype.vulnwatch.domain.SbomUpload;
import com.prototype.vulnwatch.domain.SoftwareIdentity;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.dto.SoftwareIdentityFunnelResponse;
import com.prototype.vulnwatch.dto.SoftwareIdentityPageResponse;
import com.prototype.vulnwatch.dto.SoftwareIdentitySummaryResponse;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import com.prototype.vulnwatch.repo.SbomUploadRepository;
import com.prototype.vulnwatch.repo.SoftwareIdentityRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest(properties = {
        "app.security.api-key=test-api-key",
        "app.correlation.backfill-targets-on-startup=false"
})
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class SoftwareIdentityReadServicePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("software_identity_read_service");

    private static final AtomicLong TENANT_SEQUENCE = new AtomicLong();

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        registry.add("DB_URL", DATABASE::url);
        registry.add("DB_USERNAME", DATABASE::username);
        registry.add("DB_PASSWORD", DATABASE::password);
    }

    @Autowired
    private TenantService tenantService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SoftwareIdentityRepository softwareIdentityRepository;

    @Autowired
    private AssetRepository assetRepository;

    @Autowired
    private SbomUploadRepository sbomUploadRepository;

    @Autowired
    private InventoryComponentRepository inventoryComponentRepository;

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    private FindingRepository findingRepository;

    @Autowired
    private SoftwareIdentityReadService softwareIdentityReadService;

    @BeforeEach
    void clearFunnelFixtures() {
        jdbcTemplate.execute("TRUNCATE TABLE tenant_default.assets CASCADE");
        jdbcTemplate.execute("TRUNCATE TABLE platform.software_identities, platform.vulnerabilities CASCADE");
    }

    @Test
    void funnelDoesNotCountOpenFindingWithoutApplicableComponentVulnerabilityState() {
        // The funnel's "Software With CVEs" count joins component_vulnerability_states
        // (applicability_state='APPLICABLE' AND impact_state NOT IN 'FIXED'/'NOT_IMPACTED'),
        // so an open finding that lacks a corresponding APPLICABLE CVS row does not count
        // toward softwareWithVulnerabilities. softwareWithFindings stays finding-driven
        // and so does count this fixture.

        String suffix = "openfinding-" + TENANT_SEQUENCE.incrementAndGet();
        Tenant tenant = createTenant(suffix);
        SoftwareIdentity identity = createIdentity(suffix);
        Asset asset = createAsset(tenant, "host-" + suffix);
        SbomUpload sbom = createSbom(tenant, asset, suffix);
        InventoryComponent component = createActiveComponent(tenant, asset, sbom, identity, suffix);
        Vulnerability vulnerability = createVulnerability("CVE-2099-" + suffix);
        createOpenFinding(tenant, asset, component, vulnerability);

        SoftwareIdentityFunnelResponse funnel = softwareIdentityReadService.getFunnel(tenant);

        assertNotNull(funnel);
        assertEquals(1L, funnel.recordsFound());
        assertEquals(1L, funnel.uniqueSoftware());
        assertEquals(0L, funnel.softwareWithVulnerabilities());
        assertEquals(1L, funnel.softwareWithFindings());
    }

    @Test
    void funnelDoesNotCountResolvedFindings() {
        String suffix = "resolved-" + TENANT_SEQUENCE.incrementAndGet();
        Tenant tenant = createTenant(suffix);
        SoftwareIdentity identity = createIdentity(suffix);
        Asset asset = createAsset(tenant, "host-" + suffix);
        SbomUpload sbom = createSbom(tenant, asset, suffix);
        InventoryComponent component = createActiveComponent(tenant, asset, sbom, identity, suffix);
        Vulnerability vulnerability = createVulnerability("CVE-2099-" + suffix);
        Finding finding = createOpenFinding(tenant, asset, component, vulnerability);
        finding.setStatus(FindingStatus.RESOLVED);
        findingRepository.save(finding);

        SoftwareIdentityFunnelResponse funnel = softwareIdentityReadService.getFunnel(tenant);

        assertEquals(1L, funnel.recordsFound());
        assertEquals(1L, funnel.uniqueSoftware());
        assertEquals(0L, funnel.softwareWithVulnerabilities());
        assertEquals(0L, funnel.softwareWithFindings());
    }

    @Test
    void listPageBreaksOpenFindingsDownBySeverity() {
        // The Open Findings column on the software identities list renders one chip per
        // severity bucket, so criticalFindingCount/highFindingCount must agree with the
        // vulnerability/risk-score-derived severity used everywhere else in the product.
        String suffix = "severity-" + TENANT_SEQUENCE.incrementAndGet();
        Tenant tenant = createTenant(suffix);
        SoftwareIdentity identity = createIdentity(suffix);
        Asset asset = createAsset(tenant, "host-" + suffix);
        SbomUpload sbom = createSbom(tenant, asset, suffix);
        InventoryComponent component = createActiveComponent(tenant, asset, sbom, identity, suffix);

        Vulnerability criticalVulnerability = createVulnerability("CVE-2099-critical-" + suffix);
        criticalVulnerability.setSeverity("CRITICAL");
        vulnerabilityRepository.save(criticalVulnerability);
        createOpenFinding(tenant, asset, component, criticalVulnerability);

        Vulnerability highVulnerability = createVulnerability("CVE-2099-high-" + suffix);
        createOpenFinding(tenant, asset, component, highVulnerability);

        SoftwareIdentityPageResponse page = softwareIdentityReadService.listPage(
                tenant, null, null, null, null, null, null, null, null, 0, 20);

        SoftwareIdentitySummaryResponse summary = page.content().stream()
                .filter(item -> item.id().equals(identity.getId()))
                .findFirst()
                .orElseThrow();

        assertEquals(2L, summary.openFindingCount());
        assertEquals(1L, summary.criticalFindingCount());
        assertEquals(1L, summary.highFindingCount());
    }

    private Tenant createTenant(String suffix) {
        return tenantService.getDefaultTenant();
    }

    @Test
    void installedSoftwareExcludesBomRowsFromSharedIdentitiesCountsAndDetails() {
        Tenant tenant = tenantService.getDefaultTenant();
        SoftwareIdentity shared = createIdentity("installed-shared");
        Asset host = createAsset(tenant, "installed-host");
        createActiveComponent(tenant, host, createSbom(tenant, host, "host"), shared, "installed");
        Asset application = createAsset(tenant, "bom-application");
        application.setType(AssetType.APPLICATION);
        assetRepository.save(application);
        SbomUpload bom = createSbom(tenant, application, "bom");
        bom.setFormat(SbomFormat.CYCLONEDX);
        sbomUploadRepository.save(bom);
        InventoryComponent dependency = createActiveComponent(tenant, application, bom, shared, "dependency");
        dependency.setVersion("2.0.0");inventoryComponentRepository.save(dependency);
        createOpenFinding(tenant, application, dependency, createVulnerability("CVE-2099-bom-only"));
        SoftwareIdentity bomOnly = createIdentity("bom-only");
        createActiveComponent(tenant, application, bom, bomOnly, "bom-only");
        Asset bomHost = createAsset(tenant, "host-with-sbom");
        SbomUpload hostBom = createSbom(tenant, bomHost, "host-bom");
        hostBom.setFormat(SbomFormat.SPDX);sbomUploadRepository.save(hostBom);
        createActiveComponent(tenant, bomHost, hostBom, bomOnly, "host-bom-only");

        var page = softwareIdentityReadService.listPage(tenant,null,null,null,null,null,null,null,null,0,20);
        assertEquals(1L,page.totalElements());
        assertEquals(shared.getId(),page.content().get(0).id());
        assertEquals(1L,page.content().get(0).componentCount());
        assertEquals(0L,page.content().get(0).openFindingCount());
        var funnel = softwareIdentityReadService.getFunnel(tenant);
        assertEquals(1L,funnel.recordsFound());assertEquals(1L,funnel.uniqueSoftware());
        assertEquals(0L,funnel.softwareWithFindings());
        var detail = softwareIdentityReadService.getDetail(tenant,shared.getId());
        assertEquals(1,detail.versions().size());assertEquals("1.0.0",detail.versions().get(0).version());
        org.junit.jupiter.api.Assertions.assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> softwareIdentityReadService.getDetail(tenant,bomOnly.getId()));
    }

    private SoftwareIdentity createIdentity(String suffix) {
        SoftwareIdentity identity = new SoftwareIdentity();
        identity.setCanonicalKey("vendor-" + suffix + "::product-" + suffix);
        identity.setDisplayName("Funnel Test Software " + suffix);
        identity.setVendor("vendor-" + suffix);
        identity.setProduct("product-" + suffix);
        return softwareIdentityRepository.save(identity);
    }

    @Test
    void nonBomInventoryObservationsAreRetainedForContainerAssets() {
        Tenant tenant=tenantService.getDefaultTenant();
        SoftwareIdentity identity=createIdentity("observed-container");
        Asset asset=createAsset(tenant,"observed-container");
        asset.setType(AssetType.CONTAINER_IMAGE);assetRepository.save(asset);
        createActiveComponent(tenant,asset,createSbom(tenant,asset,"observed-container"),identity,"observed-container");
        assertEquals(1L,softwareIdentityReadService.listPage(tenant,null,null,null,null,null,null,null,null,0,20).totalElements());
    }

    private Asset createAsset(Tenant tenant, String name) {
        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setType(AssetType.HOST);
        asset.setName(name);
        asset.setIdentifier("asset:" + name + "-" + UUID.randomUUID());
        return assetRepository.save(asset);
    }

    private SbomUpload createSbom(Tenant tenant, Asset asset, String suffix) {
        SbomUpload sbom = new SbomUpload();
        sbom.setTenant(tenant);
        sbom.setAsset(asset);
        sbom.setFormat(SbomFormat.HOST_INVENTORY);
        sbom.setOriginalFilename("funnel-it-" + suffix + ".json");
        return sbomUploadRepository.save(sbom);
    }

    private InventoryComponent createActiveComponent(
            Tenant tenant,
            Asset asset,
            SbomUpload sbom,
            SoftwareIdentity identity,
            String suffix
    ) {
        InventoryComponent component = new InventoryComponent();
        component.setTenant(tenant);
        component.setAsset(asset);
        component.setSbomUpload(sbom);
        component.setSoftwareIdentity(identity);
        component.setEcosystem("maven");
        component.setPackageName("funnel-it-package-" + suffix);
        component.setVersion("1.0.0");
        component.setPurl("pkg:maven/" + identity.getVendor() + "/" + identity.getProduct() + "@1.0.0");
        component.setComponentStatus(InventoryComponentStatus.ACTIVE);
        return inventoryComponentRepository.save(component);
    }

    private Vulnerability createVulnerability(String externalId) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId(externalId);
        vulnerability.setSource(VulnerabilitySource.NVD);
        vulnerability.setTitle("Funnel regression vulnerability");
        vulnerability.setSeverity("HIGH");
        vulnerability.setCvssScore(8.1);
        vulnerability.setLastModifiedAt(Instant.now());
        return vulnerabilityRepository.save(vulnerability);
    }

    private Finding createOpenFinding(
            Tenant tenant,
            Asset asset,
            InventoryComponent component,
            Vulnerability vulnerability
    ) {
        Finding finding = new Finding();
        finding.setTenant(tenant);
        finding.setAsset(asset);
        finding.setComponent(component);
        finding.setVulnerability(vulnerability);
        finding.setStatus(FindingStatus.OPEN);
        finding.setRiskScore(8.1);
        finding.setMatchedBy("funnel-it");
        return findingRepository.save(finding);
    }
}
