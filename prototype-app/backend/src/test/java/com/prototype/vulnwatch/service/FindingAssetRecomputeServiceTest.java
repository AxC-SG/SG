package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingDecisionState;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.InventoryComponentStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class FindingAssetRecomputeServiceTest {

    @Mock
    private FindingRepository findingRepository;

    @Mock
    private InventoryComponentRepository inventoryComponentRepository;

    @Mock
    private CorrelationCandidateService correlationCandidateService;

    @Mock
    private RiskPolicyService riskPolicyService;

    @Mock
    private FindingRiskService findingRiskService;

    @Mock
    private FindingWorkflowService findingWorkflowService;

    @Mock
    private ImpactEvaluationService impactEvaluationService;

    @Mock
    private FindingEvidenceService findingEvidenceService;

    @Mock
    private PrecedenceResolverService precedenceResolverService;

    @Mock
    private OrgCveRecordService orgCveRecordService;

    @Mock
    private FindingCorrelationAnalysisService findingCorrelationAnalysisService;

    @Mock
    private FindingCorrelationMutationService findingCorrelationMutationService;

    @Mock
    private SoftwareFindingCreationService softwareFindingCreation;

    private FindingAssetRecomputeService findingAssetRecomputeService;

    @BeforeEach
    void setUp() {
        findingAssetRecomputeService = new FindingAssetRecomputeService(
                findingRepository,
                inventoryComponentRepository,
                correlationCandidateService,
                riskPolicyService,
                findingRiskService,
                findingWorkflowService,
                impactEvaluationService,
                findingEvidenceService,
                precedenceResolverService,
                orgCveRecordService,
                findingCorrelationAnalysisService,
                findingCorrelationMutationService,
                softwareFindingCreation
        );
        findingAssetRecomputeService.setSuppressionMutations(TestSuppressionMutations.create());
        org.springframework.test.util.ReflectionTestUtils.setField(findingAssetRecomputeService,"applicationComponentFindings",org.mockito.Mockito.mock(ApplicationComponentFindingService.class));
    }

    @Test
    void recomputeForInactiveAssetResolvesActiveFindings() {
        Tenant tenant = new Tenant();
        tenant.setId(UUID.randomUUID());
        tenant.setName("workspace");

        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setIdentifier("asset-1");
        asset.setState(AssetState.INACTIVE);

        Finding openFinding = new Finding();
        openFinding.setStatus(FindingStatus.OPEN);

        Finding autoClosedFinding = new Finding();
        autoClosedFinding.setStatus(FindingStatus.AUTO_CLOSED);

        List<Finding> existingFindings = new ArrayList<>(List.of(openFinding, autoClosedFinding));
        when(inventoryComponentRepository.findByAssetAndComponentStatus(asset, InventoryComponentStatus.ACTIVE))
                .thenReturn(List.of());
        when(riskPolicyService.getOrCreate(tenant)).thenReturn(new RiskPolicy());
        when(findingRepository.findByAsset(asset)).thenReturn(existingFindings);

        int active = findingAssetRecomputeService.recomputeForAsset(tenant, asset);

        assertEquals(0, active);
        assertEquals(FindingStatus.RESOLVED, openFinding.getStatus());
        assertEquals(FindingDecisionState.NOT_AFFECTED, openFinding.getDecisionState());
        assertEquals(FindingStatus.AUTO_CLOSED, autoClosedFinding.getStatus());
        verify(findingWorkflowService).appendEvent(
                eq(openFinding),
                eq("AUTO_RESOLVED_ASSET_INACTIVE"),
                eq("system"),
                eq("Finding auto-resolved because asset is not active"),
                anyMap()
        );
        verify(findingRepository).saveAll(existingFindings);
    }
    private record Controlled(Tenant tenant, Asset asset, com.prototype.vulnwatch.domain.InventoryComponent component,
            Finding finding, PrecedenceResolverService.CandidateDecision decision,
            com.prototype.vulnwatch.automation.FindingAutomationStore automation) { }

    /** One HOST component with one applicable CVE whose creation an enabled automation policy controls. */
    private Controlled policyControlled(boolean existingFinding) {
        var tenant=new Tenant();tenant.setId(UUID.randomUUID());tenant.setName("tenant");
        var asset=new Asset();asset.setTenant(tenant);asset.setType(com.prototype.vulnwatch.domain.AssetType.HOST);asset.setState(AssetState.ACTIVE);asset.setIdentifier("host");
        var component=new com.prototype.vulnwatch.domain.InventoryComponent();component.setTenant(tenant);component.setAsset(asset);component.setPackageName("library");
        org.springframework.test.util.ReflectionTestUtils.setField(component,"id",UUID.randomUUID());
        var vulnerability=new com.prototype.vulnwatch.domain.Vulnerability();vulnerability.setExternalId("CVE-2099-1234");
        org.springframework.test.util.ReflectionTestUtils.setField(vulnerability,"id",UUID.randomUUID());
        var finding=new Finding();finding.setTenant(tenant);finding.setAsset(asset);finding.setComponent(component);finding.setVulnerability(vulnerability);finding.setStatus(FindingStatus.OPEN);
        var policy=new RiskPolicy();
        var target=new com.prototype.vulnwatch.domain.VulnerabilityTarget();target.setVulnerability(vulnerability);
        var decision=new PrecedenceResolverService.CandidateDecision(target,"PURL",1,.99,java.util.Map.of(),new ApplicabilityDecisionService.ApplicabilityDecision(ApplicabilityDecisionService.ApplicabilityResult.TRUE,"confirmed",java.util.Map.of()));
        var resolution=new PrecedenceResolverService.PrecedenceResolution(PrecedenceResolverService.FinalState.AFFECTED,decision,"confirmed",List.of(),List.of(),java.util.Map.of());
        var assessment=new ImpactEvaluationService.ImpactAssessment(com.prototype.vulnwatch.domain.ApplicabilityState.APPLICABLE,"confirmed","confirmed",com.prototype.vulnwatch.domain.ImpactState.IMPACTED,"confirmed","confirmed",true,FindingDecisionState.AFFECTED);
        var automation=org.mockito.Mockito.mock(com.prototype.vulnwatch.automation.FindingAutomationStore.class);
        org.springframework.test.util.ReflectionTestUtils.setField(findingAssetRecomputeService,"findingAutomation",automation);
        org.mockito.Mockito.lenient().when(automation.controlled(tenant,component)).thenReturn(true);
        when(inventoryComponentRepository.findByAssetAndComponentStatus(asset,InventoryComponentStatus.ACTIVE)).thenReturn(List.of(component));
        when(findingRepository.findByAsset(asset)).thenReturn(existingFinding ? List.of(finding) : List.of());when(riskPolicyService.getOrCreate(tenant)).thenReturn(policy);
        when(findingCorrelationAnalysisService.buildCandidateDecisionsByVulnerability(org.mockito.ArgumentMatchers.eq(component),org.mockito.ArgumentMatchers.anyList(),org.mockito.ArgumentMatchers.eq(policy))).thenReturn(java.util.Map.of(vulnerability.getId(),List.of(decision)));
        if(!existingFinding) when(findingCorrelationAnalysisService.selectAutomaticFindingCandidate(org.mockito.ArgumentMatchers.eq(component),org.mockito.ArgumentMatchers.eq(resolution),org.mockito.ArgumentMatchers.anyList())).thenReturn(decision);
        when(precedenceResolverService.resolve(List.of(decision))).thenReturn(resolution);
        when(impactEvaluationService.evaluate(org.mockito.ArgumentMatchers.eq(resolution),org.mockito.ArgumentMatchers.eq(decision),org.mockito.ArgumentMatchers.any())).thenReturn(assessment);
        return new Controlled(tenant,asset,component,finding,decision,automation);
    }

    @Test
    void policyControlledNewFindingIsLeftToThePolicyWorker() {
        var fixture=policyControlled(false);
        findingAssetRecomputeService.recomputeForAsset(fixture.tenant(),fixture.asset());
        org.mockito.Mockito.verifyNoInteractions(softwareFindingCreation);
        verify(fixture.automation()).triggered(fixture.tenant(),com.prototype.vulnwatch.automation.FindingAutomationPolicy.Trigger.INVENTORY_EVALUATED);
    }

    @Test
    void policyControlledExistingFindingKeepsItsLifecycle() {
        var fixture=policyControlled(true);
        when(softwareFindingCreation.upsert(org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.any()))
                .thenReturn(new FindingCreationService.UpsertResult(fixture.finding(),FindingCreationService.UpsertAction.UPDATED));
        assertEquals(1,findingAssetRecomputeService.recomputeForAsset(fixture.tenant(),fixture.asset()));
        assertEquals(FindingStatus.OPEN,fixture.finding().getStatus());
        verify(softwareFindingCreation).upsert(org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.any());
    }

    @Test
    void aiSoftwareAdvisoryIsCreatedEvenWhenAPolicyControlsTheComponent() {
        var fixture=policyControlled(false);
        when(findingCorrelationAnalysisService.isEligibleAiSoftwareAdvisory(fixture.component(),fixture.decision())).thenReturn(true);
        fixture.finding().setMatchedBy("PURL");fixture.finding().setRiskScore(8.8);fixture.finding().setConfidenceScore(.99);
        when(softwareFindingCreation.upsert(org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.any()))
                .thenReturn(new FindingCreationService.UpsertResult(fixture.finding(),FindingCreationService.UpsertAction.CREATED));
        findingAssetRecomputeService.recomputeForAsset(fixture.tenant(),fixture.asset());
        verify(softwareFindingCreation).upsert(org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.any());
    }

}
