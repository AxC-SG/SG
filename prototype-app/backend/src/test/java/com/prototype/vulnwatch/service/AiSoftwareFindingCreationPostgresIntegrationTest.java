package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvEvent;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvPackage;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvRange;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.BusinessCriticality;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.InventoryComponentStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.SbomFormat;
import com.prototype.vulnwatch.domain.SbomIngestionStatus;
import com.prototype.vulnwatch.domain.SbomUpload;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import com.prototype.vulnwatch.repo.RiskPolicyRepository;
import com.prototype.vulnwatch.repo.SbomUploadRepository;
import com.prototype.vulnwatch.service.vulningestion.OsvObservationNormalizer;
import com.prototype.vulnwatch.service.vulningestion.VulnerabilitySyncRunService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.ReviewedIntelligenceTestSupport;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Vulnerable AI software identified by package URL creates a finding automatically when the advisory names an explicit
 * range and is HIGH/CRITICAL, while the same package-coordinate match stays below the floor for other software,
 * MEDIUM advisories and open-ended ranges (decision 2, December 12, 2026).
 */
@SpringBootTest(properties = {
        "app.security.api-key=test-api-key",
        "app.correlation.backfill-targets-on-startup=false"
})
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class AiSoftwareFindingCreationPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_software_finding_creation");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        registry.add("DB_URL", DATABASE::url);
        registry.add("DB_USERNAME", DATABASE::username);
        registry.add("DB_PASSWORD", DATABASE::password);
    }

    @Autowired private OsvObservationNormalizer normalizer;
    @Autowired private FindingService findingService;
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

    private String highCve;
    private String mediumCve;
    private String openEndedCve;
    private String nonAiCve;

    @BeforeEach
    void reset() throws Exception {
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

        int suffix = 1000 + (int) (Math.random() * 8000);
        highCve = "CVE-2099-1" + suffix;
        mediumCve = "CVE-2099-2" + suffix;
        openEndedCve = "CVE-2099-3" + suffix;
        nonAiCve = "CVE-2099-4" + suffix;
        var run = runs.createRunningRun("OSV");
        normalizer.stage(withSeverity(record("PYSEC-H-" + suffix, highCve, "langflow", "1.3.0"), "HIGH"));
        normalizer.stage(withSeverity(record("PYSEC-M-" + suffix, mediumCve, "mlflow", "2.20.0"), "MEDIUM"));
        normalizer.stage(withSeverity(record("PYSEC-O-" + suffix, openEndedCve, "vllm", null), "CRITICAL"));
        normalizer.stage(withSeverity(record("PYSEC-N-" + suffix, nonAiCve, "requests", "2.32.0"), "HIGH"));
        runs.completeRun(run, "completed", 4, 4, 0, 0, null);
        ReviewedIntelligenceTestSupport.publishAll(context);
    }

    @Test
    void onlyBoundedHighSeverityAiSoftwareAdvisoriesCreateFindingsAutomatically() {
        Tenant tenant = tenantService.getDefaultTenant();
        InventoryComponent langflow = component(tenant, "langflow", "1.2.0");
        InventoryComponent patched = component(tenant, "langflow", "1.3.0");
        InventoryComponent mlflow = component(tenant, "mlflow", "2.19.0");
        InventoryComponent vllm = component(tenant, "vllm", "0.6.0");
        InventoryComponent requests = component(tenant, "requests", "2.31.0");

        assertEquals(1, findingService.recomputeOnSoftwareDelta(tenant.getId(), langflow.getId()));
        List<Finding> findings = findingRepository.findByComponent(langflow);
        assertEquals(1, findings.size());
        assertEquals(highCve, findings.get(0).getVulnerability().getExternalId());

        assertEquals(0, findingService.recomputeOnSoftwareDelta(tenant.getId(), patched.getId()));
        assertEquals(0, findingService.recomputeOnSoftwareDelta(tenant.getId(), mlflow.getId()));
        assertEquals(0, findingService.recomputeOnSoftwareDelta(tenant.getId(), vllm.getId()));
        assertEquals(0, findingService.recomputeOnSoftwareDelta(tenant.getId(), requests.getId()));
        for (InventoryComponent component : List.of(patched, mlflow, vllm, requests)) {
            assertTrue(findingRepository.findByComponent(component).isEmpty(), component.getPackageName());
        }

        // The excluded matches are still applicable CVEs on the workbench: the rule only gates automatic creation.
        Integer applicable = jdbcTemplate.queryForObject("""
                SELECT count(*) FROM tenant_default.component_vulnerability_states s
                JOIN platform.vulnerabilities v ON v.id = s.vulnerability_id
                WHERE s.applicability_state = 'APPLICABLE'
                  AND v.external_id IN (?, ?, ?) AND s.component_id IN (?, ?, ?)
                """, Integer.class, mediumCve, openEndedCve, nonAiCve, mlflow.getId(), vllm.getId(), requests.getId());
        assertEquals(3, applicable);
    }

    private static OsvVulnerability record(String osvId, String cve, String packageName, String fixed) {
        OsvAffected affected = new OsvAffected();
        affected.setPackage_info(OsvPackage.builder().ecosystem("PyPI").name(packageName).build());
        List<OsvEvent> events = fixed == null
                ? List.of(new OsvEvent("0", null, null))
                : List.of(new OsvEvent("0", null, null), new OsvEvent(null, fixed, null));
        affected.setRanges(List.of(new OsvRange("ECOSYSTEM", events)));
        return OsvVulnerability.builder().id(osvId).aliases(List.of(cve)).summary(packageName + " flaw")
                .modified(Instant.parse("2026-12-01T00:00:00Z")).affected(List.of(affected)).build();
    }

    private InventoryComponent component(Tenant tenant, String packageName, String version) {
        String token = UUID.randomUUID().toString().substring(0, 8);
        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setType(AssetType.APPLICATION);
        asset.setName(packageName + "-" + token);
        asset.setIdentifier("app:" + packageName + "-" + token);
        asset.setBusinessCriticality(BusinessCriticality.MEDIUM);
        asset.setState(AssetState.ACTIVE);
        asset.setLastInventoryAt(Instant.now());
        asset = assetRepository.save(asset);

        SbomUpload upload = new SbomUpload();
        upload.setTenant(tenant);
        upload.setAsset(asset);
        upload.setFormat(SbomFormat.CYCLONEDX);
        upload.setStatus(SbomIngestionStatus.SUCCESS);
        upload.setOriginalFilename(packageName + "-" + token + ".json");
        upload = sbomUploadRepository.save(upload);

        InventoryComponent component = new InventoryComponent();
        component.setTenant(tenant);
        component.setAsset(asset);
        component.setSbomUpload(upload);
        component.setEcosystem("pypi");
        component.setPackageName(packageName);
        component.setVersion(version);
        component.setPurl("pkg:pypi/" + packageName + "@" + version);
        component.setComponentStatus(InventoryComponentStatus.ACTIVE);
        component = inventoryComponentRepository.save(component);
        cpeMappings.syncActiveComponentMappings(component, List.of());
        softwareInventorySyncService.syncFromInventoryDelta(tenant, List.of(component), Instant.now());
        return component;
    }

    /** The advisory's declared severity, as OSV carries it in database_specific. */
    private static OsvVulnerability withSeverity(OsvVulnerability record, String severity) {
        var declared = new com.prototype.vulnwatch.client.http.OsvApiClient.OsvDatabaseSpecific();
        declared.setSeverity(severity);
        record.setDatabase_specific(declared);
        return record;
    }
}
