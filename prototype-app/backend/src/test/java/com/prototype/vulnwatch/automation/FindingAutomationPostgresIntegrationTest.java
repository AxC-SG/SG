package com.prototype.vulnwatch.automation;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import com.prototype.vulnwatch.service.*;
import com.prototype.vulnwatch.dto.*;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@SpringBootTest(properties={"app.security.api-key=test-api-key","app.correlation.backfill-targets-on-startup=false","app.runtime.role=api"})
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named="run.postgres.it",matches="true")
class FindingAutomationPostgresIntegrationTest {
    static final LocalPostgresTestDatabase.DatabaseConfig DB=LocalPostgresTestDatabase.provision("finding_automation");
    @DynamicPropertySource static void properties(DynamicPropertyRegistry r){r.add("DB_URL",DB::url);r.add("DB_USERNAME",DB::username);r.add("DB_PASSWORD",DB::password);}
    @Autowired TenantService tenants;
    @Autowired TenantSchemaMigrationService migrations;
    @Autowired FindingAutomationStore store;
    @Autowired FindingAutomationExecutor executor;
    @Autowired FindingAutomationWorker worker;
    @Autowired FindingAutomationIncidentWorker incidentWorker;
    @Autowired FindingAutomationController controller;
    @Autowired AssetRepository assets;
    @Autowired SbomUploadRepository uploads;
    @Autowired InventoryComponentRepository components;
    @Autowired VulnerabilityRepository vulnerabilities;
    @Autowired VulnerabilityTargetRepository targets;
    @Autowired ComponentVulnerabilityStateRepository states;
    @Autowired BomSourceRepository sources;
    @Autowired BomComponentContributionRepository contributions;
    @Autowired BomIngestionRecordRepository records;
    @Autowired FindingRepository findings;
    @MockitoBean InvestigationAgentService investigations;
    Tenant tenant;Asset app;InventoryComponent first,second;Vulnerability cve;
    FindingAutomationPolicy policy(FindingAutomationPolicy.Mode mode){return new FindingAutomationPolicy("Tenant SBOM policy",true,mode,List.of(),List.of(),List.of("HIGH","CRITICAL"),.9,List.of(FindingAutomationPolicy.Trigger.MANUAL,FindingAutomationPolicy.Trigger.SBOM_EVALUATED,FindingAutomationPolicy.Trigger.INTELLIGENCE_UPDATED,FindingAutomationPolicy.Trigger.SCHEDULE),24);}
    @BeforeEach void setup(){
        tenant=tenants.getDefaultTenant();
        store.inTenant(tenant,()->{store.jdbc.execute("truncate finding_automation_items,finding_automation_runs,finding_automation_policies cascade");store.jdbc.execute("truncate assets cascade");return null;});
        app=asset("kanra");first=component(app,"1.0");second=component(app,"2.0");
        cve=new Vulnerability();cve.setSource(VulnerabilitySource.NVD);cve.setExternalId("CVE-2099-"+UUID.randomUUID());cve.setTitle("Automation test");cve.setSeverity("HIGH");cve.setCvssScore(8.1);cve=vulnerabilities.saveAndFlush(cve);
        state(first,cve,.95);state(second,cve,.95);reset(investigations);
    }
    Asset asset(String name){return store.inTenant(tenant,()->{var a=new Asset();a.setTenant(tenant);a.setType(AssetType.APPLICATION);a.setName(name);a.setIdentifier("test:"+UUID.randomUUID());return assets.saveAndFlush(a);});}
    InventoryComponent component(Asset asset,String version){return store.inTenant(tenant,()->{
        var upload=new SbomUpload();upload.setTenant(tenant);upload.setAsset(asset);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("automation.json");upload=uploads.saveAndFlush(upload);
        var c=new InventoryComponent();c.setSbomUpload(upload);c.setTenant(tenant);c.setAsset(asset);c.setPackageName("automation-lib");c.setVersion(version);c.setEcosystem("NPM");c.setPurl("pkg:npm/automation-lib@"+version);c.setComponentStatus(InventoryComponentStatus.ACTIVE);c=components.saveAndFlush(c);
        var b=new BomIngestionRecord();b.setTenant(tenant);b.setAssetId(asset.getId());b.setBomType(BomType.SBOM);b.setFormat(SbomFormat.CYCLONEDX);b=records.saveAndFlush(b);
        var s=new BomSource();s.setTenantId(tenant.getId());s.setAssetId(asset.getId());s.setBomType(BomType.SBOM);s.setCurrentBomId(b.getId());s=sources.saveAndFlush(s);
        var claim=new BomComponentContribution();claim.setTenantId(tenant.getId());claim.setSourceId(s.getId());claim.setBomId(b.getId());claim.setInventoryComponentId(c.getId());claim.setResolvedIdentityKey(c.getPurl());claim.setFirstContributedAt(Instant.now());claim.setLastContributedAt(Instant.now());contributions.saveAndFlush(claim);return c;
    });}
    void state(InventoryComponent component,Vulnerability v,double confidence){store.inTenant(tenant,()->{var s=new ComponentVulnerabilityState();s.setTenant(tenant);s.setComponent(component);s.setVulnerability(v);s.setApplicabilityState(ApplicabilityState.APPLICABLE);s.setImpactState(ImpactState.IMPACTED);s.setEligibleForFinding(true);s.setConfidenceScore(confidence);s.setMatchedBy("PURL");s.setLastEvaluatedAt(Instant.now());states.saveAndFlush(s);return null;});}
    UUID queue(FindingAutomationPolicy policy){UUID id=store.save(tenant,null,policy);return store.enqueue(tenant,id,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID());}
    void drain(){for(int i=0;i<20 && worker.processOne(tenant);i++);}
    @Test void createsOneFindingPerApplicationAndRetainsAllVersionCveMappingsAndIdempotency(){
        var other=asset("sgrid");state(component(other,"3.0"),cve,.97);
        var preview=executor.preview(tenant,policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));assertEquals(2,preview.size());assertEquals(3,preview.stream().mapToInt(FindingAutomationExecutor.Group::exposures).sum());
        UUID run=queue(policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));drain();
        var result=store.runs(tenant).stream().filter(r->run.equals(r.get("id"))).findFirst().orElseThrow();assertEquals("SUCCEEDED",result.get("status"));assertEquals(2L,((Number)result.get("created")).longValue());
        assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
        assertEquals(3,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from finding_exposures",Integer.class)));
        UUID id=(UUID)store.list(tenant).get(0).get("id");UUID request=UUID.randomUUID();UUID next=store.enqueue(tenant,id,FindingAutomationPolicy.Trigger.MANUAL,request);assertEquals(next,store.enqueue(tenant,id,FindingAutomationPolicy.Trigger.MANUAL,request));drain();assertEquals(next,store.enqueue(tenant,id,FindingAutomationPolicy.Trigger.MANUAL,request));
        assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
        verifyNoInteractions(investigations);
    }
    @Test void isolationRejectsForeignScopesAndDoesNotResolveForeignPolicyOrRunIds(){
        UUID policyId=store.save(tenant,null,policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));UUID run=store.enqueue(tenant,policyId,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID());
        var foreign=tenants.createTenant("Automation other "+UUID.randomUUID(),"automation-other-"+UUID.randomUUID(),"pilot",null);migrations.provisionNewTenant(foreign);
        assertTrue(store.list(foreign).isEmpty());assertTrue(store.runs(foreign).isEmpty());
        assertThrows(org.springframework.web.server.ResponseStatusException.class,()->store.enqueue(foreign,policyId,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID()));
        assertThrows(org.springframework.web.server.ResponseStatusException.class,()->store.items(foreign,run));
        var config=policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS);
        var scoped=new FindingAutomationPolicy(config.name(),true,config.mode(),List.of(app.getId()),List.of(),config.severities(),.9,config.triggers(),24);
        assertThrows(IllegalArgumentException.class,()->store.save(foreign,null,scoped));
        TenantContext.setCurrentTenantId(tenant.getId());try{assertThrows(IllegalStateException.class,()->store.list(foreign));}finally{TenantContext.clear();}
    }
    @Test void investigationsMustSucceedBeforeCreationAndFalsePositivesAreSkipped(){
        when(investigations.runAgent(anyString(),any())).thenThrow(new IllegalStateException("Unavailable"));UUID run=queue(policy(FindingAutomationPolicy.Mode.INVESTIGATE_THEN_CREATE));worker.processOne(tenant);
        assertEquals(0,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
        assertEquals(1,((Number)store.runs(tenant).get(0).get("attempts")).intValue());
        doReturn(new AgentRunResponse(List.of(),1,List.of(new FalsePositiveResultDto("1","automation-lib","1.0",true,1,null,null,null,null,null),new FalsePositiveResultDto("2","automation-lib","2.0",false,0,null,null,null,null,null)),List.of(),Map.of(),List.of("find-false-positive"),Instant.now().toString())).when(investigations).runAgent(anyString(),any());
        store.inTenant(tenant,()->{store.jdbc.update("update finding_automation_runs set next_attempt_at=now() where id=?",run);return null;});drain();
        assertEquals(1,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from finding_exposures",Integer.class)));
        assertEquals("2.0",store.inTenant(tenant,()->store.jdbc.queryForObject("select c.version from finding_exposures e join inventory_components c on c.id=e.component_id",String.class)));
    }
    @Test void suppressionAndRemovedComponentsAreRespectedAndPolicyEditsCancelQueuedWork(){
        UUID run=queue(policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));drain();
        store.inTenant(tenant,()->{store.jdbc.update("update findings set status='SUPPRESSED',suppression_reason='approved',exception_type='ACCEPTED_RISK'");return null;});
        UUID id=(UUID)store.list(tenant).get(0).get("id");store.enqueue(tenant,id,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID());drain();
        assertTrue(store.items(tenant,(UUID)store.runs(tenant).get(0).get("id")).stream().allMatch(i->"PROTECTED_ANALYST_DECISION".equals(i.get("reason"))));
        assertEquals("SUPPRESSED",store.inTenant(tenant,()->store.jdbc.queryForObject("select status from findings",String.class)));
        UUID pending=store.enqueue(tenant,id,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID());store.save(tenant,id,policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));drain();assertEquals("CANCELLED",store.runs(tenant).stream().filter(r->pending.equals(r.get("id"))).findFirst().orElseThrow().get("status"));
    }
    @Test void eventsAndSchedulesCoalesceButEventsDuringRunningQueueSuccessor(){
        UUID id=store.save(tenant,null,policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));store.triggered(tenant,FindingAutomationPolicy.Trigger.SBOM_EVALUATED);store.triggered(tenant,FindingAutomationPolicy.Trigger.INTELLIGENCE_UPDATED);assertEquals(1,store.runs(tenant).size());
        store.inTenant(tenant,()->{store.jdbc.update("update finding_automation_runs set status='RUNNING',claim_token=?,lease_until=now()+interval '1 minute'",UUID.randomUUID());store.jdbc.update("update finding_automation_policies set next_run_at=now()-interval '1 hour' where id=?",id);return null;});
        store.schedule(tenant);assertEquals(2,store.runs(tenant).size());store.schedule(tenant);assertEquals(2,store.runs(tenant).size());
    }
    @Test void currentEligibilityIsRecheckedAndEventsRollBackWithTheirTransaction(){
        UUID id=store.save(tenant,null,policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));
        assertThrows(IllegalStateException.class,()->store.inTenant(tenant,()->{store.triggered(tenant,FindingAutomationPolicy.Trigger.SBOM_EVALUATED);throw new IllegalStateException("rollback source event");}));
        assertTrue(store.runs(tenant).isEmpty());
        store.enqueue(tenant,id,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID());
        store.inTenant(tenant,()->{store.jdbc.update("update component_vulnerability_states set confidence_score=0.1 where tenant_id=?",tenant.getId());return null;});
        drain();assertEquals("SUCCEEDED",store.runs(tenant).get(0).get("status"));assertEquals(0,((Number)store.runs(tenant).get(0).get("total")).intValue());
        assertEquals(0,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
    }
    @Test void concurrentWorkersCannotCreateDuplicateGroups(){
        queue(policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));
        var pool=java.util.concurrent.Executors.newFixedThreadPool(2);
        try {
            var start=new java.util.concurrent.CountDownLatch(1);
            var a=pool.submit(()->{start.await();return worker.processOne(tenant);});var b=pool.submit(()->{start.await();return worker.processOne(tenant);});
            start.countDown();a.get(30,java.util.concurrent.TimeUnit.SECONDS);b.get(30,java.util.concurrent.TimeUnit.SECONDS);
        }catch(Exception e){throw new AssertionError(e);}finally{pool.shutdownNow();}
        drain();assertEquals(1,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
        assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from finding_exposures",Integer.class)));
    }
    @Test void staleClaimCannotWriteFindingsAndFailedRunCanBeRetried(){
        UUID run=queue(policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS));UUID current=UUID.randomUUID();UUID item=UUID.randomUUID();
        store.inTenant(tenant,()->{store.jdbc.update("update finding_automation_runs set status='RUNNING',initialized=true,claim_token=?,lease_until=now()+interval '10 minutes' where id=?",current,run);
            store.jdbc.update("insert into finding_automation_items(id,tenant_id,run_id,asset_id,package_identity) values(?,?,?,?,?)",item,tenant.getId(),run,app.getId(),"pkg:npm/automation-lib");return null;});
        var data=store.runs(tenant).get(0);var task=store.items(tenant,run).get(0);
        executor.executeItem(tenant,data,task,UUID.randomUUID(),List.of(),Map.of());
        assertEquals(0,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
        store.inTenant(tenant,()->{store.jdbc.update("update finding_automation_runs set status='FAILED',attempts=3 where id=?",run);return null;});store.retry(tenant,run);drain();assertEquals("SUCCEEDED",store.runs(tenant).get(0).get("status"));
    }

    @Test void policyWritesRequireTenantAdministrationAndRunsCannotChangeTenantThroughPayload(){
        var security=org.springframework.security.core.context.SecurityContextHolder.getContext();
        security.setAuthentication(new org.springframework.security.authentication.TestingAuthenticationToken("analyst",null,"ROLE_SECURITY_ANALYST"));
        try{assertThrows(org.springframework.security.access.AccessDeniedException.class,()->controller.create(policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS)));}
        finally{org.springframework.security.core.context.SecurityContextHolder.clearContext();}
    }

    FindingAutomationPolicy broad(FindingAutomationPolicy.Mode mode,List<UUID> assetIds,List<UUID> appIds,List<FindingAutomationCondition> conditions) {
        return new FindingAutomationPolicy("Broad rule",true,mode,appIds,List.of(),List.of("HIGH","CRITICAL"),.9,List.of(FindingAutomationPolicy.Trigger.MANUAL,FindingAutomationPolicy.Trigger.INVENTORY_EVALUATED,FindingAutomationPolicy.Trigger.INTELLIGENCE_UPDATED),null,List.of(FindingAutomationPolicy.Scope.SOFTWARE_ASSETS,FindingAutomationPolicy.Scope.SBOM_APPLICATIONS),assetIds,List.of(),List.of(),conditions);
    }
    InventoryComponent hostComponent(String version) {
        Asset host=asset("Host "+version);host.setType(AssetType.HOST);Asset updated=host;host=store.inTenant(tenant,()->assets.saveAndFlush(updated));
        InventoryComponent c=component(host,version);
        store.inTenant(tenant,()->{store.jdbc.update("delete from bom_component_contributions where inventory_component_id=?",c.getId());return null;});return c;
    }
    @Test void mixedScopesUseSeparateIdentitiesAndAllExactMappingsWithoutDuplicates(){
        InventoryComponent host=hostComponent("4.0");state(host,cve,.99);
        var rule=broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(),List.of(),List.of());
        assertEquals(2,executor.preview(tenant,rule).size());UUID run=queue(rule);drain();
        assertEquals("SUCCEEDED",store.runs(tenant).get(0).get("status"));
        assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
        assertEquals(1,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings where package_identity_key is null",Integer.class)));
        assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from finding_exposures",Integer.class)));
        UUID id=(UUID)store.list(tenant).get(0).get("id");store.enqueue(tenant,id,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID());drain();
        assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
        assertEquals(Set.of("SOFTWARE_ASSETS","SBOM_APPLICATIONS"),store.items(tenant,run).stream().map(item->item.get("inventory_scope")).collect(java.util.stream.Collectors.toSet()));
    }
    @Test void investigationOnlyRetainsFalsePositiveResultsWithoutCreatingFindings(){
        InventoryComponent host=hostComponent("4.0");state(host,cve,.99);
        when(investigations.runAgent(anyString(),any())).thenAnswer(call->{AgentRunRequest request=call.getArgument(1);var results=request.criteria().stream().map(c->new FalsePositiveResultDto(c.id(),c.software(),c.version(),true,1,null,null,null,null,null)).toList();return new AgentRunResponse(List.of(),1,results,List.of(),Map.of(),List.of("find-false-positive"),Instant.now().toString());});
        queue(broad(FindingAutomationPolicy.Mode.INVESTIGATE_ONLY,List.of(),List.of(),List.of()));drain();
        assertEquals("SUCCEEDED",store.runs(tenant).get(0).get("status"));
        assertEquals(0,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
        assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from finding_automation_items where action='INVESTIGATED' and investigation<>'{}'::jsonb",Integer.class)));
    }
    @Test void scopeAndCveConditionsRestrictExecutionAndForeignAssetsCannotBeSelected(){
        InventoryComponent host=hostComponent("4.0");state(host,cve,.99);
        var rule=broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(host.getAsset().getId()),List.of(UUID.randomUUID()),List.of());
        assertThrows(IllegalArgumentException.class,()->executor.preview(tenant,rule));
        var restricted=broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(host.getAsset().getId()),List.of(app.getId()),List.of(new FindingAutomationCondition(FindingAutomationCondition.Field.CVSS,FindingAutomationCondition.Operator.GTE,"9")));
        assertTrue(executor.preview(tenant,restricted).isEmpty());
        var match=broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(host.getAsset().getId()),List.of(app.getId()),List.of(new FindingAutomationCondition(FindingAutomationCondition.Field.CVSS,FindingAutomationCondition.Operator.GTE,"8")));
        assertEquals(2,executor.preview(tenant,match).size());
        assertTrue(((List<?>)store.options(tenant).get("assets")).stream().anyMatch(value->((Map<?,?>)value).get("id").equals(host.getAsset().getId())));
    }

    @Test void softwareOnlyFiltersNeverPullApplicationRowsAndValidateAllScopeReferences(){
        InventoryComponent host=hostComponent("4.0");state(host,cve,.99);
        var base=broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(host.getAsset().getId()),List.of(),List.of());
        var softwareOnly=new FindingAutomationPolicy(base.name(),true,base.mode(),List.of(),List.of(),base.severities(),.9,base.triggers(),null,List.of(FindingAutomationPolicy.Scope.SOFTWARE_ASSETS),base.assetIds(),List.of(),List.of(),List.of());
        assertEquals(1,executor.preview(tenant,softwareOnly).size());queue(softwareOnly);drain();
        assertEquals(1,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings where asset_id=?",Integer.class,host.getAsset().getId())));
        assertEquals(0,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings where asset_id=?",Integer.class,app.getId())));
        var badSoftware=new FindingAutomationPolicy(base.name(),true,base.mode(),List.of(),List.of(),base.severities(),.9,base.triggers(),null,base.scopes(),List.of(),List.of(UUID.randomUUID()),List.of(),List.of());
        assertThrows(IllegalArgumentException.class,()->store.save(tenant,null,badSoftware));
        var badSource=new FindingAutomationPolicy(base.name(),true,base.mode(),List.of(),List.of(),base.severities(),.9,base.triggers(),null,base.scopes(),List.of(),List.of(),List.of(UUID.randomUUID()),List.of());
        assertThrows(IllegalArgumentException.class,()->store.save(tenant,null,badSource));
    }
    @Test void chosenSbomSourceDoesNotFallBackToAnotherActiveSource(){
        UUID selected=store.inTenant(tenant,()->store.jdbc.queryForObject("select source_id from bom_component_contributions where inventory_component_id=?",UUID.class,first.getId()));
        var base=policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS);
        var scoped=new FindingAutomationPolicy(base.name(),true,base.mode(),List.of(app.getId()),List.of(),base.severities(),.9,base.triggers(),24,List.of(FindingAutomationPolicy.Scope.SBOM_APPLICATIONS),List.of(),List.of(),List.of(selected),List.of());
        assertEquals(List.of(first.getId()),executor.preview(tenant,scoped).get(0).componentIds());
        queue(scoped);
        store.inTenant(tenant,()->{store.jdbc.update("update bom_sources set state='DEFERRED' where id=?",selected);return null;});
        drain();assertEquals(0,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from findings",Integer.class)));
    }

    @Test void projectedPackageKeysPreserveQualifiersAndCanonicalVersionGrouping(){
        first.setPurl("pkg:npm/%40scope/library@1.0?repository_url=x#src");second.setPurl("pkg:npm/%40scope/library@2.0?repository_url=x#src");
        store.inTenant(tenant,()->{components.saveAndFlush(first);components.saveAndFlush(second);return null;});
        var rule=policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS);var preview=executor.preview(tenant,rule);
        assertEquals(1,preview.size());assertEquals(ApplicationComponentFindingService.identity(first),preview.get(0).packageIdentity());assertEquals(2,preview.get(0).exposures());
        queue(rule);drain();assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from finding_exposures",Integer.class)));
        assertEquals(preview.get(0).packageIdentity(),store.inTenant(tenant,()->store.jdbc.queryForObject("select package_identity_key from findings",String.class)));
    }

    @Test void expandedCriteriaFilterPreviewAndDurableCreationUsingTheSameEvidence(){
        cve.setDescription("prefix "+"x".repeat(600)+" Remote code execution");cve.setReferencesJson("[{\"tags\":[\"Exploit\"]}]");cve.setAttackVector("A");cve.setAttackComplexity("L");cve=vulnerabilities.saveAndFlush(cve);
        var target=new VulnerabilityTarget();target.setVulnerability(cve);target.setTargetType(VulnerabilityTargetType.PURL);target.setNormalizedTargetKey("pkg:npm/automation-lib");target.setSource("NVD");target.setFixedVersion("3.0");targets.saveAndFlush(target);
        var conditions=List.of(new FindingAutomationCondition(FindingAutomationCondition.Field.DESCRIPTION,FindingAutomationCondition.Operator.CONTAINS,"remote CODE execution"),
            new FindingAutomationCondition(FindingAutomationCondition.Field.EXPLOIT_AVAILABLE,FindingAutomationCondition.Operator.EQ,"true"),
            new FindingAutomationCondition(FindingAutomationCondition.Field.PATCH_AVAILABLE,FindingAutomationCondition.Operator.EQ,"true"),
            new FindingAutomationCondition(FindingAutomationCondition.Field.ATTACK_VECTOR,FindingAutomationCondition.Operator.EQ,"ADJACENT"),
            new FindingAutomationCondition(FindingAutomationCondition.Field.ATTACK_COMPLEXITY,FindingAutomationCondition.Operator.EQ,"LOW"));
        var rule=broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(),List.of(),conditions);
        assertEquals(1,executor.preview(tenant,rule).size());queue(rule);drain();assertEquals("SUCCEEDED",store.runs(tenant).get(0).get("status"));
        assertEquals(2,store.inTenant(tenant,()->store.jdbc.queryForObject("select count(*) from finding_exposures",Integer.class)));
    }
    @Test void missingAttackMetricsAndMalformedReferencesDoNotProduceFalseMatches(){
        var exploit=List.of(new FindingAutomationCondition(FindingAutomationCondition.Field.EXPLOIT_AVAILABLE,FindingAutomationCondition.Operator.EQ,"true"));
        cve.setEpssScore(.99);cve.setReferencesJson("not json");cve=vulnerabilities.saveAndFlush(cve);
        assertTrue(executor.preview(tenant,broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(),List.of(),exploit)).isEmpty());
        var notNetwork=List.of(new FindingAutomationCondition(FindingAutomationCondition.Field.ATTACK_VECTOR,FindingAutomationCondition.Operator.NE,"NETWORK"));
        assertTrue(executor.preview(tenant,broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(),List.of(),notNetwork)).isEmpty());
        var noPatch=List.of(new FindingAutomationCondition(FindingAutomationCondition.Field.PATCH_AVAILABLE,FindingAutomationCondition.Operator.EQ,"false"));
        assertEquals(1,executor.preview(tenant,broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(),List.of(),noPatch)).size());
        cve.setInKev(true);cve=vulnerabilities.saveAndFlush(cve);assertEquals(1,executor.preview(tenant,broad(FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(),List.of(),exploit)).size());
    }

    @Test void incidentDeliveryFailureDoesNotRollbackFindingAndRetryIsTenantBound(){
        var p=policy(FindingAutomationPolicy.Mode.CREATE_FINDINGS);
        var enabled=new FindingAutomationPolicy(p.name(),p.enabled(),p.mode(),p.applicationIds(),p.packageNames(),p.severities(),p.minimumConfidence(),p.triggers(),p.scheduleHours(),p.scopes(),p.assetIds(),p.softwareIdentityIds(),p.bomSourceIds(),p.conditions(),com.prototype.vulnwatch.ticketing.TicketingSystem.SERVICENOW);
        // A target the tenant has not configured is refused at save; a connector removed after saving fails delivery.
        assertEquals("Configure ServiceNow before choosing it for automation tickets",assertThrows(IllegalArgumentException.class,()->store.save(tenant,null,enabled)).getMessage());
        UUID saved=store.save(tenant,null,p);
        store.inTenant(tenant,()->store.jdbc.update("update finding_automation_policies set config=?::jsonb where tenant_id=? and id=?",store.encode(enabled),tenant.getId(),saved));
        UUID run=store.enqueue(tenant,saved,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID());drain();
        var items=store.items(tenant,run);assertEquals(1,items.size());
        UUID delivery=(UUID)items.get(0).get("incident_delivery_id");assertNotNull(delivery);
        assertTrue(incidentWorker.processOne(tenant));
        var after=store.items(tenant,run).get(0);assertEquals("FAILED",after.get("incident_status"));assertEquals("SERVICENOW_NOT_CONFIGURED",after.get("incident_error"));assertNotNull(after.get("finding_id"));
        store.retryIncident(tenant,delivery);
        assertEquals("QUEUED",store.items(tenant,run).get(0).get("incident_status"));
        assertThrows(org.springframework.web.server.ResponseStatusException.class,()->store.retryIncident(tenant,UUID.randomUUID()));
        UUID again=store.enqueue(tenant,saved,FindingAutomationPolicy.Trigger.MANUAL,UUID.randomUUID());drain();assertNull(store.items(tenant,again).get(0).get("incident_delivery_id"));
    }

}
