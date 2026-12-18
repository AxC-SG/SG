package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;
import java.time.Instant;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class ApplicationComponentFindingServiceTest {
    FindingRepository findings=mock(FindingRepository.class);
    FindingExposureRepository exposures=mock(FindingExposureRepository.class);
    ComponentVulnerabilityStateRepository states=mock(ComponentVulnerabilityStateRepository.class);
    List<Finding> parents=new ArrayList<>(); List<FindingExposure> children=new ArrayList<>();
    Tenant tenant=new Tenant();
    ApplicationComponentFindingService service;
    FindingWorkflowService workflow=mock(FindingWorkflowService.class);
    EntityManager em=mock(EntityManager.class);
    Set<UUID> campaignMembers=new HashSet<>();
    @BeforeEach void setup() {
        tenant.setId(UUID.randomUUID());
        JdbcTemplate creationJdbc=mock(JdbcTemplate.class);
        when(creationJdbc.queryForObject(anyString(),eq(Boolean.class),any(),any())).thenReturn(true);
        doAnswer(call -> {Finding f=call.getArgument(0);f.setStatus(FindingStatus.OPEN);f.setClosedAt(null);f.setClosedReason(null);return null;}).when(workflow).reopenByObservation(any(),any(),any());
        when(em.createNativeQuery(anyString())).thenAnswer(sql -> {
            jakarta.persistence.Query query=mock(jakarta.persistence.Query.class);UUID[] bound=new UUID[1];
            when(query.setParameter(eq(1),any())).thenAnswer(p -> {bound[0]=p.getArgument(1);return query;});
            when(query.getSingleResult()).thenAnswer(r -> campaignMembers.contains(bound[0])?1L:0L);return query;});
        service=new ApplicationComponentFindingService(findings,exposures,states,new ObjectMapper(),em,workflow);
        ReflectionTestUtils.setField(service,"creation",new FindingCreationService(findings,creationJdbc));
        ReflectionTestUtils.setField(service,"risk",mock(FindingRiskService.class));ReflectionTestUtils.setField(service,"policies",mock(RiskPolicyService.class));
        when(findings.saveAndFlush(any())).thenAnswer(call -> {Finding f=call.getArgument(0);if(f.getId()==null)ReflectionTestUtils.setField(f,"id",UUID.randomUUID());if(!parents.contains(f))parents.add(f);return f;});
        when(findings.findByTenant_IdAndAsset_IdAndPackageIdentityKey(any(),any(),any())).thenAnswer(call -> parents.stream().filter(f -> f.getTenant().getId().equals(call.getArgument(0)) && f.getAsset().getId().equals(call.getArgument(1)) && f.getPackageIdentityKey().equals(call.getArgument(2))).findFirst());
        when(findings.findByAsset(any())).thenReturn(List.of());
        when(exposures.findByTenantIdAndFinding_Id(any(),any())).thenAnswer(call -> children.stream().filter(e -> e.getTenantId().equals(call.getArgument(0)) && e.getFinding().getId().equals(call.getArgument(1))).toList());
        when(exposures.saveAndFlush(any())).thenAnswer(call -> {FindingExposure e=call.getArgument(0);if(!children.contains(e))children.add(e);return e;});
    }
    Asset app(String name){Asset a=new Asset();ReflectionTestUtils.setField(a,"id",UUID.randomUUID());a.setTenant(tenant);a.setName(name);a.setType(AssetType.APPLICATION);a.setState(AssetState.ACTIVE);return a;}
    InventoryComponent component(Asset app,String version){InventoryComponent c=new InventoryComponent();ReflectionTestUtils.setField(c,"id",UUID.randomUUID());c.setAsset(app);c.setTenant(tenant);c.setVersion(version);c.setPackageName("acorn");c.setPurl("pkg:npm/acorn@"+version);c.setComponentStatus(InventoryComponentStatus.ACTIVE);return c;}
    Vulnerability cve(String id){Vulnerability v=new Vulnerability();v.setId(UUID.randomUUID());v.setExternalId(id);v.setSeverity("HIGH");return v;}
    Finding candidate(InventoryComponent c,Vulnerability v){Finding f=new Finding();f.setTenant(tenant);f.setAsset(c.getAsset());f.setComponent(c);f.setVulnerability(v);f.setStatus(FindingStatus.OPEN);f.setFirstObservedAt(Instant.now());return f;}
    @Test void groupsVersionsAndAdvisoriesPerApplicationAndIsIdempotent() throws Exception {
        Asset kanra=app("kanra"),sgrid=app("sgrid");var one=component(kanra,"8.16.0");var two=component(kanra,"8.19.0");var other=component(sgrid,"8.19.0");var a=cve("CVE-1");var b=cve("CVE-2");
        var first=service.upsert(candidate(one,a));service.upsert(candidate(two,a));service.upsert(candidate(two,b));service.upsert(candidate(other,b));service.upsert(candidate(two,b));
        assertEquals(2,parents.size());assertEquals(4,children.size());assertEquals(3,new ObjectMapper().readTree(first.finding().getEvidence()).path("exposures").size());
        assertEquals(first.finding().getId(),children.get(2).getFinding().getId());assertNotEquals(children.get(2).getFinding().getId(),children.get(3).getFinding().getId());
    }
    @Test void resolvesOnlyWhenEveryExposureIsClearedAndReopensOnRecurrence() {
        var c=component(app("kanra"),"1");var v=cve("CVE-1");Finding parent=service.upsert(candidate(c,v)).finding();
        children.get(0).setState("UNKNOWN");service.refresh(parent);assertEquals(FindingStatus.OPEN,parent.getStatus());assertEquals(FindingDecisionState.UNDER_INVESTIGATION,parent.getDecisionState());
        children.get(0).setState("CLEARED");service.refresh(parent);assertEquals(FindingStatus.RESOLVED,parent.getStatus());
        service.upsert(candidate(c,v));assertEquals(FindingStatus.OPEN,parent.getStatus());
    }
    @Test void consolidatesEarlierOpenRecordsWithoutInflatingOpenFindingCounts() {
        var c=component(app("kanra"),"1");var v=cve("CVE-1");var legacy=candidate(c,v);ReflectionTestUtils.setField(legacy,"id",UUID.randomUUID());
        var state=new ComponentVulnerabilityState();state.setComponent(c);state.setVulnerability(v);state.setApplicabilityState(ApplicabilityState.APPLICABLE);state.setEligibleForFinding(true);
        when(findings.findByAsset(c.getAsset())).thenReturn(List.of(legacy));when(states.findByTenant_IdAndComponent_Id(tenant.getId(),c.getId())).thenReturn(List.of(state));
        var parent=service.upsert(candidate(c,v)).finding();
        assertEquals(parent.getId(),legacy.getIntelligenceMergedIntoId());assertEquals(FindingStatus.AUTO_CLOSED,legacy.getStatus());assertEquals(FindingCloseReason.AUTO_DUPLICATE,legacy.getClosedReason());assertEquals(1,children.size());
    }
    Finding legacy(InventoryComponent c,Vulnerability v){var legacy=candidate(c,v);ReflectionTestUtils.setField(legacy,"id",UUID.randomUUID());when(findings.findByAsset(c.getAsset())).thenReturn(List.of(legacy));return legacy;}
    @Test void foldLeavesAnAnalystDecisionOnItsOwnRecord() {
        var c=component(app("kanra"),"1");var v=cve("CVE-1");var legacy=legacy(c,v);legacy.setStatus(FindingStatus.SUPPRESSED);
        service.upsert(candidate(c,v));
        assertNull(legacy.getIntelligenceMergedIntoId());assertEquals(FindingStatus.SUPPRESSED,legacy.getStatus());
    }
    @Test void foldLeavesAMemberOfARunningCampaignOnItsOwnRecord() {
        var c=component(app("kanra"),"1");var v=cve("CVE-1");var legacy=legacy(c,v);campaignMembers.add(legacy.getId());
        service.upsert(candidate(c,v));
        assertNull(legacy.getIntelligenceMergedIntoId());assertEquals(FindingStatus.OPEN,legacy.getStatus());
    }
    @Test void foldMovesTheTicketToTheGroupedFinding() {
        var c=component(app("kanra"),"1");var v=cve("CVE-1");var legacy=legacy(c,v);legacy.setIncidentId("INC0012");legacy.setIncidentProvider("SERVICENOW");
        var parent=service.upsert(candidate(c,v)).finding();
        assertEquals("INC0012",parent.getIncidentId());assertEquals("SERVICENOW",parent.getIncidentProvider());assertNull(legacy.getIncidentId());
    }
    @Test void clearedFindingIsClosedAsNotObserved() {
        var c=component(app("kanra"),"1");Finding parent=service.upsert(candidate(c,cve("CVE-1"))).finding();
        children.get(0).setState("CLEARED");service.refresh(parent);
        assertEquals(FindingCloseReason.AUTO_NOT_OBSERVED,parent.getClosedReason());
    }
    @Test void suppressionStaysWhenANewExposureArrives() {
        var c=component(app("kanra"),"1");Finding parent=service.upsert(candidate(c,cve("CVE-1"))).finding();parent.setStatus(FindingStatus.SUPPRESSED);
        var result=service.upsert(candidate(c,cve("CVE-2")));
        assertEquals(FindingStatus.SUPPRESSED,parent.getStatus());assertEquals(FindingCreationService.UpsertAction.UNCHANGED,result.action());assertEquals(2,children.size());
    }
    @Test void callerLifecycleRunsOnTheGroupedFinding() {
        var c=component(app("kanra"),"1");service.upsert(candidate(c,cve("CVE-1")));
        var result=service.upsert(candidate(c,cve("CVE-2")),existing -> FindingCreationService.UpsertAction.UNCHANGED);
        assertEquals(FindingCreationService.UpsertAction.UNCHANGED,result.action());verify(workflow,never()).reopenByObservation(any(),any(),any());
    }
    @Test void identityKeepsNamespaceAndQualifiersWithoutVersion(){var c=component(app("app"),"1");c.setPurl("pkg:maven/org.example/acorn@1?type=jar");assertEquals("pkg:maven/org.example/acorn?type=jar",ApplicationComponentFindingService.identity(c));}
}
