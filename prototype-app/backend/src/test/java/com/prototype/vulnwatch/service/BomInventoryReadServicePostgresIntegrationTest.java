package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.InventoryComponentStatus;
import com.prototype.vulnwatch.domain.SbomFormat;
import com.prototype.vulnwatch.domain.SbomUpload;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.dto.BomComponentSummaryResponse;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import com.prototype.vulnwatch.repo.SbomUploadRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest(properties = {
        "app.security.api-key=test-api-key",
        "app.correlation.backfill-targets-on-startup=false"
})
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class BomInventoryReadServicePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("bom_inventory_read_service");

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
    private AssetRepository assetRepository;

    @Autowired
    private InventoryComponentRepository inventoryComponentRepository;

    @Autowired
    private SbomUploadRepository sbomUploadRepository;

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    private FindingRepository findingRepository;

    @Autowired
    private BomInventoryReadService bomInventoryReadService;

    @Autowired private com.prototype.vulnwatch.repo.BomIngestionRecordRepository bomRecords;
    @Autowired private com.prototype.vulnwatch.repo.BomComponentRepository bomComponents;
    @Autowired private com.prototype.vulnwatch.repo.BomComponentRelationshipRepository relationships;

    @Autowired private com.prototype.vulnwatch.repo.BomSourceRepository membershipSources;
    @Autowired private com.prototype.vulnwatch.repo.BomComponentContributionRepository membershipClaims;

    @BeforeEach
    void clearFixtures() {
        jdbcTemplate.execute("TRUNCATE TABLE tenant_default.assets CASCADE");
        jdbcTemplate.execute("TRUNCATE TABLE platform.vulnerabilities CASCADE");
    }

    @Test
    void componentTypesUnionCurrentSupportedSourcesAndDoNotDoubleCountOrResurrectHistory() {
        Tenant tenant = tenantService.getDefaultTenant();
        Asset app = createApplicationAsset(tenant, "shared-membership-app");
        SbomUpload latest = createSbom(tenant, app, "latest-ai-membership");
        InventoryComponent component = createActiveComponent(tenant, app, latest, "shared-membership");
        var ai = membershipBom(tenant, app, latest, com.prototype.vulnwatch.domain.BomType.AI_BOM);
        var sbom = membershipBom(tenant, app, createSbom(tenant, app, "older-sbom"), com.prototype.vulnwatch.domain.BomType.SBOM);
        var duplicateType = membershipBom(tenant, app, createSbom(tenant, app, "second-sbom"), com.prototype.vulnwatch.domain.BomType.SBOM);
        var aiClaim = membershipClaim(tenant, ai, component);
        var sbomClaim = membershipClaim(tenant, sbom, component);
        membershipClaim(tenant, duplicateType, component);
        assertEquals(List.of("AI_BOM", "SBOM"), membershipTypes(tenant, component));

        // Pausing future source work does not revoke evidence in its current accepted document.
        var held = membershipSources.findById(ai.getSourceId()).orElseThrow();
        held.setState(com.prototype.vulnwatch.domain.BomSourceState.HELD_ENTITLEMENT); membershipSources.save(held);
        assertEquals(List.of("AI_BOM", "SBOM"), membershipTypes(tenant, component));

        sbomClaim.setContributionState(com.prototype.vulnwatch.domain.BomContributionState.WITHDRAWN);
        sbomClaim.setWithdrawnAt(Instant.now()); membershipClaims.save(sbomClaim);
        duplicateType.setStatus(com.prototype.vulnwatch.domain.BomStatus.SUPERSEDED); bomRecords.save(duplicateType);
        // Latest-upload compatibility must not resurrect a withdrawn source for a tracked component.
        component.setSbomUpload(sbomUploadRepository.findById(sbom.getSbomUploadId()).orElseThrow());
        inventoryComponentRepository.save(component);
        assertEquals(List.of("AI_BOM"), membershipTypes(tenant, component));
        assertEquals(3, membershipClaims.findByInventoryComponentIdIn(List.of(component.getId())).size());
        assertEquals(com.prototype.vulnwatch.domain.BomContributionState.SUPPORTED,
                membershipClaims.findById(aiClaim.getId()).orElseThrow().getContributionState());
    }

    @Test
    void membershipsRejectNonCurrentDocumentsAndCrossApplicationClaimsAndKeepLegacyFallbackScoped() {
        Tenant tenant = tenantService.getDefaultTenant();
        Asset app = createApplicationAsset(tenant, "member-app");
        Asset other = createApplicationAsset(tenant, "unrelated-member-app");
        SbomUpload upload = createSbom(tenant, app, "member-upload");
        var component = createActiveComponent(tenant, app, upload, "member");
        var ai = membershipBom(tenant, app, upload, com.prototype.vulnwatch.domain.BomType.AI_BOM);
        membershipClaim(tenant, ai, component);
        var stale = membershipBom(tenant, app, createSbom(tenant, app, "old-current"), com.prototype.vulnwatch.domain.BomType.SBOM);
        membershipClaim(tenant, stale, component);
        var source = membershipSources.findById(stale.getSourceId()).orElseThrow();
        source.setCurrentBomId(null); membershipSources.save(source);
        var unrelated = membershipBom(tenant, other, createSbom(tenant, other, "unrelated"), com.prototype.vulnwatch.domain.BomType.VENDOR);
        membershipClaim(tenant, unrelated, component);
        assertEquals(List.of("AI_BOM"), membershipTypes(tenant, component));

        var legacyUpload = createSbom(tenant, app, "legacy-untracked");
        var legacy = createActiveComponent(tenant, app, legacyUpload, "legacy");
        membershipBom(tenant, app, legacyUpload, com.prototype.vulnwatch.domain.BomType.SBOM);
        assertEquals(List.of("SBOM"), membershipTypes(tenant, legacy));
        var badLegacy = createActiveComponent(tenant, other, legacyUpload, "legacy-wrong-application");
        assertEquals(List.of(), membershipTypes(tenant, badLegacy));
        Tenant foreign = new Tenant(); foreign.setId(UUID.randomUUID());
        assertEquals(List.of(), bomInventoryReadService.getBomComponentSummaries(foreign, 0, 50));
        assertEquals(List.of(), bomInventoryReadService.getAllBomComponentSummaries(foreign));
        assertEquals(List.of(), bomInventoryReadService.getAllBomComponentSummaries(foreign, app.getId()));
        assertEquals(List.of(), bomInventoryReadService.getAllBomComponentSummaries(tenant, UUID.randomUUID()));
        var all = bomInventoryReadService.getAllBomComponentSummaries(tenant);
        for (var application : List.of(app, other)) {
            assertEquals(all.stream().filter(row -> row.assetId().equals(application.getId().toString())).toList(),
                    bomInventoryReadService.getAllBomComponentSummaries(tenant, application.getId()));
        }
    }

    private List<String> membershipTypes(Tenant tenant, InventoryComponent component) {
        return bomInventoryReadService.getBomComponentSummaries(tenant, 0, 100).stream()
                .filter(row -> row.componentId().equals(component.getId().toString())).findFirst().orElseThrow().bomTypes();
    }

    private com.prototype.vulnwatch.domain.BomIngestionRecord membershipBom(Tenant tenant, Asset app, SbomUpload upload,
                                                                         com.prototype.vulnwatch.domain.BomType type) {
        var source = new com.prototype.vulnwatch.domain.BomSource();
        source.setTenantId(tenant.getId()); source.setAssetId(app.getId()); source.setBomType(type);
        source = membershipSources.save(source);
        var bom = new com.prototype.vulnwatch.domain.BomIngestionRecord();
        bom.setTenant(tenant); bom.setAssetId(app.getId()); bom.setBomType(type); bom.setFormat(SbomFormat.CYCLONEDX);
        bom.setSourceId(source.getId()); bom.setSbomUploadId(upload.getId()); bom = bomRecords.save(bom);
        source.setCurrentBomId(bom.getId()); membershipSources.save(source);
        return bom;
    }

    private com.prototype.vulnwatch.domain.BomComponentContribution membershipClaim(Tenant tenant,
            com.prototype.vulnwatch.domain.BomIngestionRecord bom, InventoryComponent component) {
        var claim = new com.prototype.vulnwatch.domain.BomComponentContribution();
        claim.setTenantId(tenant.getId()); claim.setSourceId(bom.getSourceId()); claim.setBomId(bom.getId());
        claim.setInventoryComponentId(component.getId()); claim.setResolvedIdentityKey(component.getPurl());
        claim.setFirstContributedAt(Instant.now()); claim.setLastContributedAt(Instant.now());
        return membershipClaims.save(claim);
    }

    @Test
    void bomComponentSummariesBreakOpenFindingsDownBySeverity() {
        // The BOM Components Findings column renders one chip per severity bucket, so
        // criticalFindingCount/highFindingCount must agree with the vulnerability/risk-score
        // -derived severity used everywhere else in the product.
        String suffix = "bom-severity-" + TENANT_SEQUENCE.incrementAndGet();
        Tenant tenant = tenantService.getDefaultTenant();
        Asset asset = createApplicationAsset(tenant, "app-" + suffix);
        SbomUpload sbom = createSbom(tenant, asset, suffix);
        InventoryComponent component = createActiveComponent(tenant, asset, sbom, suffix);

        Vulnerability criticalVulnerability = createVulnerability("CVE-2099-critical-" + suffix, "CRITICAL");
        createOpenFinding(tenant, asset, component, criticalVulnerability);

        Vulnerability highVulnerability = createVulnerability("CVE-2099-high-" + suffix, "HIGH");
        createOpenFinding(tenant, asset, component, highVulnerability);

        List<BomComponentSummaryResponse> summaries = bomInventoryReadService.getBomComponentSummaries(tenant, 0, 50);

        BomComponentSummaryResponse summary = summaries.stream()
                .filter(item -> item.componentId().equals(component.getId().toString()))
                .findFirst()
                .orElseThrow();

        assertEquals(2, summary.findingCount());
        assertEquals(1, summary.criticalFindingCount());
        assertEquals(1, summary.highFindingCount());
    }

    @Test
    void bomComponentFindingsBelongToTheExactInventoryComponent() {
        String suffix = "bom-component-scope-" + TENANT_SEQUENCE.incrementAndGet();
        Tenant tenant = tenantService.getDefaultTenant();
        Asset firstAsset = createApplicationAsset(tenant, "first-" + suffix);
        Asset secondAsset = createApplicationAsset(tenant, "second-" + suffix);
        InventoryComponent affected = createActiveComponent(tenant, firstAsset,
                createSbom(tenant, firstAsset, suffix + "-first"), suffix);
        InventoryComponent unaffected = createActiveComponent(tenant, secondAsset,
                createSbom(tenant, secondAsset, suffix + "-second"), suffix);
        unaffected.setVersion("2.0.0");
        inventoryComponentRepository.save(unaffected);
        createOpenFinding(tenant, firstAsset, affected,
                createVulnerability("CVE-2099-" + suffix, "CRITICAL"));

        List<BomComponentSummaryResponse> summaries = bomInventoryReadService.getBomComponentSummaries(tenant, 0, 50);
        BomComponentSummaryResponse affectedSummary = summaries.stream()
                .filter(item -> item.componentId().equals(affected.getId().toString())).findFirst().orElseThrow();
        BomComponentSummaryResponse unaffectedSummary = summaries.stream()
                .filter(item -> item.componentId().equals(unaffected.getId().toString())).findFirst().orElseThrow();

        assertEquals(1, affectedSummary.findingCount());
        assertEquals(1, affectedSummary.criticalFindingCount());
        assertEquals(0, unaffectedSummary.findingCount());
        assertEquals(0, unaffectedSummary.criticalFindingCount());
    }

    @Test
    void summariesCountDistinctDirectDependenciesOnlyFromActiveBoms() {
        Tenant tenant = tenantService.getDefaultTenant();
        Asset app = createApplicationAsset(tenant, "dependency-app");
        var bom = new com.prototype.vulnwatch.domain.BomIngestionRecord();
        bom.setTenant(tenant); bom.setAssetId(app.getId());
        bom.setBomType(com.prototype.vulnwatch.domain.BomType.SBOM);
        bom.setFormat(SbomFormat.CYCLONEDX);
        bom = bomRecords.save(bom);
        var source = dependencyComponent(tenant, bom.getId(), "source", "pkg:npm/source@1");
        var target = dependencyComponent(tenant, bom.getId(), "target", "pkg:npm/target@1");
        var duplicate = dependencyComponent(tenant, bom.getId(), "target-copy", "pkg:npm/target@1");
        for (var item : List.of(target, duplicate)) {
            var edge = new com.prototype.vulnwatch.domain.BomComponentRelationship();
            edge.setTenantId(tenant.getId()); edge.setBomId(bom.getId());
            edge.setSourceRef(source.getName()); edge.setTargetRef(item.getName());
            edge.setSourceComponentId(source.getId()); edge.setTargetComponentId(item.getId());
            edge.setRelationshipType("DEPENDS_ON"); relationships.save(edge);
        }
        var summary = bomInventoryReadService.getBomComponentSummaries(tenant, 0, 50).stream()
                .filter(item -> item.componentId().equals(source.getId().toString())).findFirst().orElseThrow();
        assertEquals(List.of("pkg:npm/target@1"), summary.directDependencyKeys());
        bom.setStatus(com.prototype.vulnwatch.domain.BomStatus.SUPERSEDED); bomRecords.save(bom);
        assertEquals(0, bomInventoryReadService.getBomComponentSummaries(tenant, 0, 50).size());
    }

    @Test
    void cryptoRowsListTheSameRelationshipsAsTheirRelationshipsTab() {
        Tenant tenant = tenantService.getDefaultTenant();
        Asset app = createApplicationAsset(tenant, "crypto-relationships");
        var bom = membershipBom(tenant, app, createSbom(tenant, app, "crypto-relationships"), com.prototype.vulnwatch.domain.BomType.CBOM);
        var algorithm = cryptoAsset(tenant, bom, "RSA");
        var key = cryptoAsset(tenant, bom, "signing-key");
        var unrelated = cryptoAsset(tenant, bom, "AES");
        cryptoEdge(tenant, bom, "ASSET", app.getId(), algorithm.getId(), "APPLICATION_USES");
        cryptoEdge(tenant, bom, "COMPONENT", key.getId(), algorithm.getId(), "DEPENDS_ON");
        cryptoEdge(tenant, bom, "COMPONENT", key.getId(), algorithm.getId(), "USES_ALGORITHM");
        // More than 100 relationships are neither cut from the list nor from the tab.
        for (int i = 0; i < 101; i++) cryptoEdge(tenant, bom, "COMPONENT", cryptoAsset(tenant, bom, "user-" + i).getId(), key.getId(), "USES_ALGORITHM");

        var rows = bomInventoryReadService.getAllBomComponentSummaries(tenant).stream()
                .collect(java.util.stream.Collectors.toMap(BomComponentSummaryResponse::packageName, row -> row));
        assertEquals(List.of("APPLICATION_USES", "DEPENDS_ON", "USES_ALGORITHM"), rows.get("RSA").cryptoRelationships().stream()
                .map(com.prototype.vulnwatch.dto.CbomVisibilityDtos.Relationship::relationshipType).toList());
        assertEquals(app.getName(), rows.get("RSA").cryptoRelationships().get(0).otherName());
        assertEquals(103, rows.get("signing-key").cryptoRelationships().size());
        assertEquals(List.of(), rows.get("AES").cryptoRelationships());
        for (var asset : List.of(algorithm, key, unrelated)) {
            assertEquals(cryptoVisibility.component(tenant, asset.getId()).relationships(),
                    rows.get(asset.getName()).cryptoRelationships());
        }
    }

    @Autowired private com.prototype.vulnwatch.service.cbom.CbomVisibilityService cryptoVisibility;
    @Autowired private com.prototype.vulnwatch.repo.CbomComponentRepository cryptoAssets;
    @Autowired private com.prototype.vulnwatch.repo.CbomRelationshipRepository cryptoEdges;

    private com.prototype.vulnwatch.domain.CbomComponent cryptoAsset(Tenant tenant,
            com.prototype.vulnwatch.domain.BomIngestionRecord bom, String name) {
        var asset = new com.prototype.vulnwatch.domain.CbomComponent();
        asset.setTenant(tenant); asset.setSourceBom(bom); asset.setName(name); asset.setBomRef(name);
        asset.setComponentFingerprint(name); asset.setAssetType(com.prototype.vulnwatch.domain.CbomAssetType.ALGORITHM);
        return cryptoAssets.save(asset);
    }

    private void cryptoEdge(Tenant tenant, com.prototype.vulnwatch.domain.BomIngestionRecord bom, String sourceType,
            UUID sourceId, UUID targetId, String type) {
        var edge = new com.prototype.vulnwatch.domain.CbomRelationship();
        edge.setTenant(tenant); edge.setSourceBom(bom); edge.setSourceType(sourceType); edge.setSourceId(sourceId);
        edge.setTargetType("COMPONENT"); edge.setTargetId(targetId); edge.setRelationshipType(type); edge.setEvidenceKind("DECLARED");
        cryptoEdges.save(edge);
    }

    @Test
    void dependencyMappingUnionsExactClaimsAndRepeatedOccurrencesWithoutCrossApplicationClaims() {
        Tenant tenant = tenantService.getDefaultTenant();
        Asset app = createApplicationAsset(tenant, "occurrence-dependencies");
        var upload = createSbom(tenant, app, "occurrence-dependencies");
        var bom = membershipBom(tenant, app, upload, com.prototype.vulnwatch.domain.BomType.SBOM);
        var inventory = createActiveComponent(tenant, app, upload, "occurrence-source");
        var first = dependencyComponent(tenant, bom.getId(), "first-occurrence", inventory.getPurl());
        var second = dependencyComponent(tenant, bom.getId(), "second-occurrence", inventory.getPurl());
        var target = dependencyComponent(tenant, bom.getId(), "dependency", "pkg:npm/dependency@1");
        var claim = membershipClaim(tenant, bom, inventory);
        claim.setBomComponentId(first.getId()); membershipClaims.save(claim);
        var otherApp = createApplicationAsset(tenant, "other-dependency-app");
        var unrelated = createActiveComponent(tenant, otherApp, upload, "unrelated-source");
        unrelated.setPurl(inventory.getPurl()); inventoryComponentRepository.save(unrelated);
        var invalid = membershipClaim(tenant, bom, unrelated);
        invalid.setBomComponentId(second.getId()); membershipClaims.save(invalid);
        for (var source : List.of(first, second)) {
            var edge = new com.prototype.vulnwatch.domain.BomComponentRelationship();
            edge.setTenantId(tenant.getId()); edge.setBomId(bom.getId());
            edge.setSourceRef(source.getName()); edge.setTargetRef(target.getName());
            edge.setSourceComponentId(source.getId()); edge.setTargetComponentId(target.getId());
            edge.setRelationshipType("DEPENDS_ON"); relationships.save(edge);
        }
        var summaries = bomInventoryReadService.getBomComponentSummaries(tenant, 0, 50);
        var mapped = summaries.stream().filter(r -> r.componentId().equals(inventory.getId().toString())).findFirst().orElseThrow();
        var other = summaries.stream().filter(r -> r.componentId().equals(unrelated.getId().toString())).findFirst().orElseThrow();
        assertEquals(summaries, bomInventoryReadService.getAllBomComponentSummaries(tenant));
        assertEquals(summaries.subList(0, 1), bomInventoryReadService.getBomComponentSummaries(tenant, 0, 1));
        assertEquals(summaries.subList(1, 2), bomInventoryReadService.getBomComponentSummaries(tenant, 1, 1));
        assertEquals(List.of(), bomInventoryReadService.getBomComponentSummaries(tenant, Integer.MAX_VALUE, 2000));
        assertEquals(List.of("pkg:npm/dependency@1"), mapped.directDependencyKeys());
        assertEquals(List.of(), other.directDependencyKeys());
    }

    private com.prototype.vulnwatch.domain.BomComponent dependencyComponent(Tenant tenant, UUID bomId, String name, String purl) {
        var component = new com.prototype.vulnwatch.domain.BomComponent();
        component.setTenant(tenant); component.setBomId(bomId); component.setName(name);
        component.setVersion("1"); component.setCpe(""); component.setPurl(purl);
        return bomComponents.save(component);
    }

    @Autowired private TenantSchemaExecutionService groupSchemas;
    @Autowired private ApplicationComponentFindingCommands groupedCommands;
    @Autowired private ApplicationComponentFindingService groupedService;
    @Autowired private com.prototype.vulnwatch.repo.ComponentVulnerabilityStateRepository assessmentRepository;
    @Autowired private org.springframework.transaction.PlatformTransactionManager transactionManager;

    @Test
    void groupsApplicableVersionsPerAppAndSkipsAppsWithoutCves() {
        Tenant tenant=tenantService.getDefaultTenant();
        Asset kanra=createApplicationAsset(tenant,"kanra-group"), sgrid=createApplicationAsset(tenant,"sgrid-group");
        var first=createActiveComponent(tenant,kanra,createSbom(tenant,kanra,"group1"),"same-package");
        var second=createActiveComponent(tenant,kanra,createSbom(tenant,kanra,"group2"),"second-record");
        second.setPackageName(first.getPackageName());second.setVersion("2.0.0");second.setPurl("pkg:maven/bom-it/same-package@2.0.0");inventoryComponentRepository.save(second);
        var third=createActiveComponent(tenant,sgrid,createSbom(tenant,sgrid,"group3"),"third-record");
        third.setPackageName(first.getPackageName());third.setPurl(first.getPurl());inventoryComponentRepository.save(third);
        var cve=createVulnerability("CVE-2099-GROUP-1","HIGH");
        for (var component:List.of(first,second)) {
            var state=new com.prototype.vulnwatch.domain.ComponentVulnerabilityState();state.setTenant(tenant);state.setComponent(component);state.setVulnerability(cve);state.setApplicabilityState(com.prototype.vulnwatch.domain.ApplicabilityState.APPLICABLE);state.setEligibleForFinding(true);assessmentRepository.save(state);
        }
        var request=new ApplicationComponentFindingCommands.Request(first.getId(),List.of(kanra.getId(),sgrid.getId()),List.of(first.getId(),second.getId(),third.getId()),"Upgrade package","HIGH",null,List.of("patching"),"Group regression");
        var preview=groupedCommands.preview(tenant,request);
        assertEquals(1,preview.findingCount());assertEquals(2,preview.exposureCount());assertEquals(2,preview.applications().get(0).affectedVersions().size());
        var result=groupedCommands.create(tenant,request,"test");assertEquals(1,result.createdCount());assertEquals(1,result.skippedApplications().size());
        assertEquals(1,groupedCommands.create(tenant,request,"test").updatedCount());
        assertEquals(2,jdbcTemplate.queryForObject("select count(*) from tenant_default.finding_exposures",Integer.class));
        assertEquals(1,jdbcTemplate.queryForObject("select count(*) from tenant_default.findings where package_identity_key is not null",Integer.class));
        assertEquals(result.findingIds().get(0),bomInventoryReadService.getComponentFindings(tenant,second.getId()).get(0).getId());
        groupSchemas.run(tenant,() -> new org.springframework.transaction.support.TransactionTemplate(transactionManager).executeWithoutResult(tx -> {
            var state=assessmentRepository.findByTenant_IdAndComponent_Id(tenant.getId(),first.getId()).get(0);state.setApplicabilityState(com.prototype.vulnwatch.domain.ApplicabilityState.NOT_APPLICABLE);state.setEligibleForFinding(false);assessmentRepository.saveAndFlush(state);
            groupedService.reconcileComponent(tenant,first);
        }));
        assertEquals("OPEN",jdbcTemplate.queryForObject("select status from tenant_default.findings where package_identity_key is not null",String.class));
        var sgridState=new com.prototype.vulnwatch.domain.ComponentVulnerabilityState();sgridState.setTenant(tenant);sgridState.setComponent(third);sgridState.setVulnerability(cve);sgridState.setApplicabilityState(com.prototype.vulnwatch.domain.ApplicabilityState.APPLICABLE);sgridState.setEligibleForFinding(true);assessmentRepository.save(sgridState);
        var both=groupedCommands.create(tenant,request,"test");assertEquals(1,both.createdCount());assertEquals(1,both.updatedCount());assertEquals(2,both.findingIds().size());

    }

    @Test
    void findingCreationHonorsSelectedVersionRowsAndAddsLaterSelectionsToTheSameFinding() {
        Tenant tenant=tenantService.getDefaultTenant();
        Asset app=createApplicationAsset(tenant,"selected-versions");
        var first=createActiveComponent(tenant,app,createSbom(tenant,app,"selected1"),"selected-package");
        var second=createActiveComponent(tenant,app,createSbom(tenant,app,"selected2"),"different-record");
        second.setPackageName(first.getPackageName());second.setVersion("2.0.0");second.setPurl("pkg:maven/bom-it/selected-package@2.0.0");inventoryComponentRepository.save(second);
        for(var component:List.of(first,second)) {
            var vulnerability=createVulnerability("CVE-2099-SELECT-"+component.getVersion(),"HIGH");
            var state=new com.prototype.vulnwatch.domain.ComponentVulnerabilityState();state.setTenant(tenant);state.setComponent(component);state.setVulnerability(vulnerability);state.setApplicabilityState(com.prototype.vulnwatch.domain.ApplicabilityState.APPLICABLE);state.setEligibleForFinding(true);assessmentRepository.save(state);
        }
        var selected=new ApplicationComponentFindingCommands.Request(first.getId(),List.of(app.getId()),List.of(first.getId()),"Selected version","HIGH",null,List.of(),null);
        var preview=groupedCommands.preview(tenant,selected);
        assertEquals(List.of("1.0.0"),preview.applications().get(0).affectedVersions());
        assertEquals(List.of("CVE-2099-SELECT-1.0.0"),preview.applications().get(0).cves());
        var created=groupedCommands.create(tenant,selected,"test");assertEquals(1,created.createdCount());
        assertEquals(List.of(first.getId()),jdbcTemplate.queryForList("select component_id from tenant_default.finding_exposures",UUID.class));
        var invalid=new ApplicationComponentFindingCommands.Request(first.getId(),List.of(app.getId()),List.of(UUID.randomUUID()),"Invalid","HIGH",null,List.of(),null);
        org.junit.jupiter.api.Assertions.assertThrows(org.springframework.web.server.ResponseStatusException.class,() -> groupedCommands.preview(tenant,invalid));
        var later=new ApplicationComponentFindingCommands.Request(second.getId(),List.of(app.getId()),List.of(second.getId()),"Add second version","HIGH",null,List.of(),null);
        assertEquals(List.of("2.0.0"),groupedCommands.preview(tenant,later).applications().get(0).affectedVersions());
        var updated=groupedCommands.create(tenant,later,"test");assertEquals(1,updated.updatedCount());assertEquals(created.findingIds(),updated.findingIds());
        assertEquals(2,jdbcTemplate.queryForObject("select count(*) from tenant_default.finding_exposures",Integer.class));
    }

    @Autowired private FindingCreationService commonCreation;

    @Test
    void commonCreationSerializesConcurrentGridRequestsAndRejectsForeignSubjects() throws Exception {
        Tenant tenant=tenantService.getDefaultTenant();
        Asset host=createApplicationAsset(tenant,"common-host");host.setType(AssetType.HOST);assetRepository.save(host);
        var component=createActiveComponent(tenant,host,createSbom(tenant,host,"common-host-bom"),"common-host-package");
        var vulnerability=createVulnerability("CVE-2099-COMMON","HIGH");
        var identity=FindingIdentity.software(tenant.getId(),host.getId(),component.getId(),vulnerability.getId());
        var ready=new java.util.concurrent.CountDownLatch(2);var start=new java.util.concurrent.CountDownLatch(1);
        var factories=new java.util.concurrent.atomic.AtomicInteger();
        var executor=java.util.concurrent.Executors.newFixedThreadPool(2);
        java.util.concurrent.Callable<FindingCreationService.UpsertResult> request=()->groupSchemas.run(tenant,()->new org.springframework.transaction.support.TransactionTemplate(transactionManager).execute(tx->{
            ready.countDown();try {if(!start.await(10,java.util.concurrent.TimeUnit.SECONDS))throw new IllegalStateException("start timeout");}catch(InterruptedException error){Thread.currentThread().interrupt();throw new IllegalStateException(error);}
            return commonCreation.upsert(tenant,identity,()->{
                factories.incrementAndGet();Finding candidate=new Finding();candidate.setTenant(tenant);candidate.setAsset(host);candidate.setComponent(component);candidate.setVulnerability(vulnerability);candidate.setStatus(FindingStatus.OPEN);candidate.setMatchedBy("common-concurrency-test");return candidate;
            },existing->FindingCreationService.UpsertAction.UNCHANGED);
        }));
        try {
            var first=executor.submit(request);var second=executor.submit(request);
            org.junit.jupiter.api.Assertions.assertTrue(ready.await(10,java.util.concurrent.TimeUnit.SECONDS));start.countDown();
            var a=first.get(20,java.util.concurrent.TimeUnit.SECONDS);var b=second.get(20,java.util.concurrent.TimeUnit.SECONDS);
            assertEquals(a.finding().getId(),b.finding().getId());assertEquals(1,factories.get());
            assertEquals(1,java.util.stream.Stream.of(a,b).filter(result->result.action()==FindingCreationService.UpsertAction.CREATED).count());
        } finally {start.countDown();executor.shutdownNow();}
        assertEquals(1,jdbcTemplate.queryForObject("select count(*) from tenant_default.findings where component_id=?",Integer.class,component.getId()));
        var foreign=FindingIdentity.software(tenant.getId(),host.getId(),UUID.randomUUID(),vulnerability.getId());
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,()->groupSchemas.run(tenant,()->commonCreation.upsert(tenant,foreign,()->{throw new AssertionError("Foreign subject factory must not run");},existing->FindingCreationService.UpsertAction.UNCHANGED)));
    }

    private Asset createApplicationAsset(Tenant tenant, String name) {
        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setType(AssetType.APPLICATION);
        asset.setName(name);
        asset.setIdentifier("asset:" + name + "-" + UUID.randomUUID());
        return assetRepository.save(asset);
    }

    private SbomUpload createSbom(Tenant tenant, Asset asset, String suffix) {
        SbomUpload sbom = new SbomUpload();
        sbom.setTenant(tenant);
        sbom.setAsset(asset);
        sbom.setFormat(SbomFormat.CYCLONEDX);
        sbom.setOriginalFilename("bom-inventory-it-" + suffix + ".json");
        return sbomUploadRepository.save(sbom);
    }

    private InventoryComponent createActiveComponent(Tenant tenant, Asset asset, SbomUpload sbom, String suffix) {
        InventoryComponent component = new InventoryComponent();
        component.setTenant(tenant);
        component.setAsset(asset);
        component.setSbomUpload(sbom);
        component.setEcosystem("maven");
        component.setPackageName("bom-it-package-" + suffix);
        component.setVersion("1.0.0");
        component.setPurl("pkg:maven/bom-it/" + suffix + "@1.0.0");
        component.setComponentStatus(InventoryComponentStatus.ACTIVE);
        return inventoryComponentRepository.save(component);
    }

    private Vulnerability createVulnerability(String externalId, String severity) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId(externalId);
        vulnerability.setSource(VulnerabilitySource.NVD);
        vulnerability.setTitle("BOM inventory regression vulnerability");
        vulnerability.setSeverity(severity);
        vulnerability.setCvssScore("CRITICAL".equals(severity) ? 9.5 : 8.1);
        vulnerability.setLastModifiedAt(Instant.now());
        return vulnerabilityRepository.save(vulnerability);
    }

    private Finding createOpenFinding(Tenant tenant, Asset asset, InventoryComponent component, Vulnerability vulnerability) {
        Finding finding = new Finding();
        finding.setTenant(tenant);
        finding.setAsset(asset);
        finding.setComponent(component);
        finding.setVulnerability(vulnerability);
        finding.setStatus(FindingStatus.OPEN);
        finding.setRiskScore(vulnerability.getCvssScore());
        finding.setMatchedBy("bom-inventory-it");
        return findingRepository.save(finding);
    }
}
