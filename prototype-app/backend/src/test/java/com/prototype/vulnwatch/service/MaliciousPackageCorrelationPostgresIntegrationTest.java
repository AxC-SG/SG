package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvPackage;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.BusinessCriticality;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.InventoryComponentStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.SbomFormat;
import com.prototype.vulnwatch.domain.SbomIngestionStatus;
import com.prototype.vulnwatch.domain.SbomUpload;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.FindingResponse;
import com.prototype.vulnwatch.dto.FindingsFilter;
import com.prototype.vulnwatch.dto.FindingWorkflowUpdateRequest;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import com.prototype.vulnwatch.repo.RiskPolicyRepository;
import com.prototype.vulnwatch.repo.SbomUploadRepository;
import com.prototype.vulnwatch.service.vulningestion.OsvCorrelationProjector;
import com.prototype.vulnwatch.service.vulningestion.VulnerabilitySyncRunService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.ReviewedIntelligenceTestSupport;
import org.springframework.context.ApplicationContext;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * An OSV {@code MAL-} record for a PyPI package reaches a tenant's inventory through the ordinary correlation, is
 * reported as malicious AI software, and is not closed when the package disappears (decision December 12, 2026).
 */
@SpringBootTest(properties = {
        "app.security.api-key=test-api-key",
        "app.correlation.backfill-targets-on-startup=false"
})
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class MaliciousPackageCorrelationPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("malicious_package_correlation");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        registry.add("DB_URL", DATABASE::url);
        registry.add("DB_USERNAME", DATABASE::username);
        registry.add("DB_PASSWORD", DATABASE::password);
    }

    @Autowired private OsvCorrelationProjector projector;
    @Autowired private FindingService findingService;
    @Autowired private FindingQueryService findingQueryService;
    @Autowired private FindingWorkflowService findingWorkflowService;
    @Autowired private FindingProjectionQueryService projectionQueries;
    @Autowired private FindingListProjectionService projections;
    @Autowired private TenantService tenantService;
    @Autowired private AssetRepository assetRepository;
    @Autowired private SbomUploadRepository sbomUploadRepository;
    @Autowired private InventoryComponentRepository inventoryComponentRepository;
    @Autowired private FindingRepository findingRepository;
    @Autowired private RiskPolicyRepository riskPolicyRepository;
    @Autowired private InventoryComponentCpeMappingService cpeMappings;
    @Autowired private SoftwareInventorySyncService softwareInventorySyncService;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private VulnerabilitySyncRunService runs;
    @Autowired private ApplicationContext context;

    private String maliciousId;

    @BeforeEach
    void reset() {
        jdbcTemplate.execute("TRUNCATE TABLE tenant_default.assets CASCADE");
        Tenant tenant = tenantService.getDefaultTenant();
        RiskPolicy policy = riskPolicyRepository.findByTenant(tenant).orElseGet(() -> {
            RiskPolicy created = new RiskPolicy();
            created.setTenant(tenant);
            return created;
        });
        policy.setFindingGenerationMode(RiskPolicy.FindingGenerationMode.AUTO);
        policy.touch();
        riskPolicyRepository.save(policy);
        maliciousId = "MAL-2099-" + (1000 + (int) (Math.random() * 8000));
        OsvAffected affected = new OsvAffected();
        affected.setPackage_info(OsvPackage.builder().ecosystem("PyPI").name("litellm").build());
        affected.setVersions(List.of("1.82.7", "1.82.8"));
        OsvVulnerability record = OsvVulnerability.builder().id(maliciousId).summary("Malicious code in litellm")
                .modified(Instant.parse("2026-12-01T00:00:00Z")).affected(List.of(affected)).build();
        // Staged by a real OSV run and published through the reviewed pipeline, as in production.
        var run = runs.createRunningRun("OSV");
        projector.project(record, "{}", null, null, null);
        runs.completeRun(run, "completed", 1, 1, 0, 0, null);
        ReviewedIntelligenceTestSupport.publishAll(context);
    }

    @Test
    void maliciousPackageBecomesACriticalAiSoftwareFindingThatRemovalDoesNotClose() {
        Tenant tenant = tenantService.getDefaultTenant();
        InventoryComponent component = component(tenant, "1.82.7");
        InventoryComponent clean = component(tenant, "1.83.0");

        assertEquals(1, findingService.recomputeOnSoftwareDelta(tenant.getId(), component.getId()));
        assertEquals(0, findingService.recomputeOnSoftwareDelta(tenant.getId(), clean.getId()));
        Finding finding = findingRepository.findByComponent(component).get(0);
        assertEquals(maliciousId, finding.getVulnerability().getExternalId());

        FindingResponse response = findingQueryService.toResponse(finding);
        assertTrue(response.malicious());
        assertEquals("CRITICAL", response.severity());
        assertEquals("AI_GATEWAY", response.aiSoftwareClass());

        // Both paging paths agree on the malicious filter; the projection path also serves the AI-software scope.
        assertEquals(1, findingRepository.findAll(FindingFilterSpecifications.byFilter(tenant, filter(true, null))).size());
        assertEquals(0, findingRepository.findAll(FindingFilterSpecifications.byFilter(tenant, filter(false, null))).size());
        projections.refreshTenant(tenant);
        assertEquals(List.of(finding.getId()), ids(tenant, filter(true, null)));
        assertEquals(List.of(finding.getId()), ids(tenant, filter(null, true)));
        assertThrows(ResponseStatusException.class,
                () -> findingRepository.findAll(FindingFilterSpecifications.byFilter(tenant, filter(null, true))));

        component.setComponentStatus(InventoryComponentStatus.RETIRED);
        inventoryComponentRepository.save(component);
        findingService.recomputeOnSoftwareDelta(tenant.getId(), component.getId());

        Finding held = findingRepository.findById(finding.getId()).orElseThrow();
        assertEquals(FindingStatus.OPEN, held.getStatus());
        assertEquals(MaliciousAdvisories.REMOVED_PENDING_ROTATION, held.getWorkflowSubstate());
        ResponseStatusException refused = assertThrows(ResponseStatusException.class, () -> findingWorkflowService.updateWorkflow(
                held.getId(), new FindingWorkflowUpdateRequest("RESOLVED", null, null, null, null, "analyst")));
        assertEquals(409, refused.getStatusCode().value());

        // The attestation runs as an authenticated tenant member, as the HTTP request would.
        var snapshot = TenantContext.capture();
        var security = SecurityContextHolder.createEmptyContext();
        security.setAuthentication(new UsernamePasswordAuthenticationToken("owner@example.test", "",
                List.of(new SimpleGrantedAuthority("ROLE_TENANT_ADMIN"))));
        SecurityContextHolder.setContext(security);
        try {
            TenantContext.setCurrentTenantId(tenant.getId());
            TenantContext.setCurrentSchemaName(tenant.getSchemaName());
            findingWorkflowService.attestMaliciousRemoval(held.getId(), true, true, "Rotated keys on the gateway host");
        } finally {
            SecurityContextHolder.clearContext();
            TenantContext.restore(snapshot);
        }
        Finding closed = findingRepository.findById(finding.getId()).orElseThrow();
        assertEquals(FindingStatus.RESOLVED, closed.getStatus());
        assertEquals("owner@example.test", closed.getClosedBy());
        assertNull(closed.getWorkflowSubstate());
    }

    private List<UUID> ids(Tenant tenant, FindingsFilter filter) {
        return projectionQueries.loadRows(tenant, filter).stream()
                .map(FindingListProjectionService.ProjectionRecord::findingId).toList();
    }

    private static FindingsFilter filter(Boolean malicious, Boolean aiSoftware) {
        return new FindingsFilter(null, null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                malicious, aiSoftware);
    }

    private InventoryComponent component(Tenant tenant, String version) {
        String token = UUID.randomUUID().toString().substring(0, 8);
        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setType(AssetType.APPLICATION);
        asset.setName("gateway-" + token);
        asset.setIdentifier("app:gateway-" + token);
        asset.setBusinessCriticality(BusinessCriticality.MEDIUM);
        asset.setState(AssetState.ACTIVE);
        asset.setLastInventoryAt(Instant.now());
        asset = assetRepository.save(asset);

        SbomUpload upload = new SbomUpload();
        upload.setTenant(tenant);
        upload.setAsset(asset);
        upload.setFormat(SbomFormat.CYCLONEDX);
        upload.setStatus(SbomIngestionStatus.SUCCESS);
        upload.setOriginalFilename("gateway-" + token + ".json");
        upload = sbomUploadRepository.save(upload);

        InventoryComponent component = new InventoryComponent();
        component.setTenant(tenant);
        component.setAsset(asset);
        component.setSbomUpload(upload);
        component.setEcosystem("pypi");
        component.setPackageName("litellm");
        component.setVersion(version);
        component.setPurl("pkg:pypi/litellm@" + version);
        component.setComponentStatus(InventoryComponentStatus.ACTIVE);
        component = inventoryComponentRepository.save(component);
        cpeMappings.syncActiveComponentMappings(component, List.of());
        softwareInventorySyncService.syncFromInventoryDelta(tenant, List.of(component), Instant.now());
        return component;
    }
}
