package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.*;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.jdbc.core.JdbcTemplate;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@SpringBootTest(properties={"app.runtime.role=api","app.bom.evaluation.auto-on-ingest=true","app.security.api-key=test-api-key","app.correlation.backfill-targets-on-startup=false"})
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named="run.postgres.it",matches="true")
class BomEvaluationPostgresIntegrationTest {
    static final LocalPostgresTestDatabase.DatabaseConfig DB=LocalPostgresTestDatabase.provision("bom_evaluation");
    @DynamicPropertySource static void database(DynamicPropertyRegistry r) {
        r.add("DB_URL",DB::url);r.add("DB_USERNAME",DB::username);r.add("DB_PASSWORD",DB::password);
    }
    @Autowired BomEvaluationService service;
    @Autowired BomInventoryReadService reads;
    @Autowired TenantService tenants;
    @Autowired TenantSchemaExecutionService schemas;
    @Autowired BomIngestionRecordRepository boms;
    @Autowired AssetRepository assets;
    @Autowired SbomUploadRepository uploads;
    @Autowired InventoryComponentRepository components;
    @Autowired CbomComponentRepository cryptoComponents;
    @Autowired BomSourceRepository sources;
    @Autowired AiBomDeclaredResourceRepository aiResources;
    @Autowired JdbcTemplate jdbc;
    @Autowired org.springframework.context.ApplicationEventPublisher events;
    @Autowired org.springframework.transaction.PlatformTransactionManager manager;
    @MockitoBean FindingComponentRecomputeService software;

    @BeforeEach void resetEvaluator() { reset(software); }

    @Test void deduplicatesActiveJobsAndFinishesEmptyScopeWithVisibleActivity() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            var bom=bom(tenant,null);
            var a=service.enqueue(tenant,bom.getId(),"ALL","test","MANUAL");
            assertEquals(a.id(),service.enqueue(tenant,bom.getId(),"ALL","test","MANUAL").id());
            service.batch(tenant);
            var job=service.list(tenant,bom.getId()).get(0);
            assertEquals("SUCCEEDED",job.get("status"));
            assertEquals(0,((Number)job.get("processed")).intValue());
            assertTrue(service.events(tenant,a.id(),0).stream().anyMatch(e -> "COMPLETED".equals(e.get("code"))));
            service.schedule(tenant,bom.getId(),new BomEvaluationService.Schedule(true,24,"ALL"));
            assertEquals(true,service.schedule(tenant,bom.getId()).get("enabled"));
            service.scheduleDue(tenant);
            var scheduled=service.list(tenant,bom.getId()).get(0);
            assertEquals("QUEUED",scheduled.get("status"));
            service.cancel(tenant,(UUID)scheduled.get("id"));
        });
    }

    @Test void busyIntelligenceFenceDoesNotConsumeRetriesAndResumesAfterRelease() throws Exception {
        var tenant=tenants.getDefaultTenant();
        UUID job=schemas.run(tenant,() -> service.enqueue(tenant,bom(tenant,null).getId(),"ALL","test","MANUAL").id());
        try(var connection=java.sql.DriverManager.getConnection(DB.url(),DB.username(),DB.password())) {
            connection.setAutoCommit(false);
            try(var statement=connection.prepareStatement("select required_revision from platform.tenant_intelligence_processing where tenant_id=? for update")) {
                statement.setObject(1,tenant.getId());
                try(var rows=statement.executeQuery()) { assertTrue(rows.next()); }
            }
            long started=System.nanoTime();
            schemas.run(tenant,() -> service.batch(tenant));
            assertTrue(java.time.Duration.ofNanos(System.nanoTime()-started).toSeconds()<10,"A busy fence must not wait for the batch timeout");
            var waiting=jdbc.queryForMap("select status,phase,attempts,processed from tenant_default.bom_evaluation_jobs where id=?",job);
            assertEquals("QUEUED",waiting.get("status"));
            assertEquals("WAITING_FOR_INPUTS",waiting.get("phase"));
            assertEquals(0,((Number)waiting.get("attempts")).intValue());
            assertEquals(0,((Number)waiting.get("processed")).intValue());
            assertTrue(schemas.run(tenant,() -> service.events(tenant,job,0)).stream().anyMatch(e -> "INPUTS_BUSY".equals(e.get("code"))));
            connection.rollback();
        }
        schemas.run(tenant,() -> {
            jdbc.update("update bom_evaluation_jobs set next_attempt_at=now() where id=?",job);
            service.batch(tenant);
            assertEquals("SUCCEEDED",jdbc.queryForObject("select status from bom_evaluation_jobs where id=?",String.class,job));
        });
    }

    @Test void cancelledWorkIsNotEvaluatedAndInvalidModesAreRejected() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            var bom=bom(tenant,null);var accepted=service.enqueue(tenant,bom.getId(),"ALL","test","MANUAL");
            service.cancel(tenant,accepted.id()); service.batch(tenant);
            assertEquals("CANCELLED",service.list(tenant,bom.getId()).get(0).get("status"));
            assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.enqueue(tenant,bom.getId(),"INVALID","test","MANUAL"));
            verifyNoInteractions(software);
        });
    }

    @Test void completedEmptyCandidateChecksShowNoMatchWhileStaleOrMissingInputsDoNot() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            Asset asset=new Asset();asset.setTenant(tenant);asset.setName("status fixture");asset.setIdentifier(UUID.randomUUID().toString());asset.setType(AssetType.APPLICATION);asset=assets.save(asset);
            SbomUpload upload=new SbomUpload();upload.setTenant(tenant);upload.setAsset(asset);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("status.json");upload=uploads.save(upload);
            InventoryComponent c=new InventoryComponent();c.setTenant(tenant);c.setAsset(asset);c.setSbomUpload(upload);c.setPackageName("status-fixture");c.setPurl("pkg:npm/status-fixture@1.0.0");c.setVersion("1.0.0");c.setEcosystem("npm");c=components.save(c);
            UUID component=c.getId();var bom=bom(tenant,upload.getId());
            assertEquals("NOT_EVALUATED",reads.getComponentDetail(tenant,component).correlationState());
            var job=service.enqueueSoftwareReassessment(tenant,bom.getId(),"test");service.batch(tenant);
            assertEquals("SUCCEEDED",jdbc.queryForObject("select status from bom_evaluation_jobs where id=?",String.class,job.id()));
            assertEquals("NO_MATCH",jdbc.queryForObject("select outcome from bom_evaluation_items where job_id=?",String.class,job.id()));
            assertEquals("NO_MATCH",reads.getComponentDetail(tenant,component).correlationState());
            String fingerprint=jdbc.queryForObject("select input_fingerprint from bom_evaluation_items where job_id=?",String.class,job.id());
            assertTrue(fingerprint.startsWith("software-correlation-v2:"));
            jdbc.update("update inventory_components set last_observed_at=now(),license='MIT',is_eol=true,eol_checked_at=now(),support_phase='unsupported' where id=?",component);
            assertEquals("NO_MATCH",reads.getComponentDetail(tenant,component).correlationState());
            assertEquals(fingerprint,jdbc.queryForObject("select "+BomCorrelationStatus.fingerprintSql("c")+" from inventory_components c where id=?",String.class,component));
            jdbc.update("update bom_evaluation_items set outcome='UNKNOWN' where job_id=?",job.id());
            assertEquals("NO_MATCH",reads.getComponentDetail(tenant,component).correlationState());
            jdbc.update("update inventory_components set version='2.0.0' where id=?",component);
            assertEquals("NOT_EVALUATED",reads.getComponentDetail(tenant,component).correlationState());
            jdbc.update("update inventory_components set purl='pkg:generic/status-fixture@2.0.0' where id=?",component);
            jdbc.update("update bom_evaluation_items set input_fingerprint=(select "+BomCorrelationStatus.fingerprintSql("c")+" from inventory_components c where id=?) where job_id=?",component,job.id());
            assertEquals("UNKNOWN",reads.getComponentDetail(tenant,component).correlationState());
        });
    }

    @Test void failedBatchRollsBackItsCheckpointAndRetainsPendingWork() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            Asset asset=new Asset(); asset.setTenant(tenant);asset.setName("evaluation fixture");asset.setIdentifier(UUID.randomUUID().toString());asset.setType(AssetType.APPLICATION);asset=assets.save(asset);
            SbomUpload upload=new SbomUpload();upload.setTenant(tenant);upload.setAsset(asset);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("fixture.json");upload=uploads.save(upload);
            InventoryComponent c=new InventoryComponent();c.setTenant(tenant);c.setAsset(asset);c.setSbomUpload(upload);c.setPackageName("fixture");c.setPurl("pkg:npm/fixture@1.0.0");c.setVersion("1.0.0");c.setEcosystem("npm");c=components.save(c);
            var bom=bom(tenant,upload.getId());
            var accepted=service.enqueue(tenant,bom.getId(),"ALL","test","MANUAL");
            when(software.recomputeOnSoftwareDeltaBatch(eq(tenant.getId()),anyCollection())).thenThrow(new IllegalStateException("secret must not be logged"));
            service.batch(tenant);
            var job=service.list(tenant,bom.getId()).get(0);
            assertEquals(0,((Number)job.get("processed")).intValue());
            assertEquals("PENDING",jdbc.queryForObject("select status from bom_evaluation_items where job_id=?",String.class,accepted.id()));
            assertEquals("QUEUED",job.get("status"));
            assertTrue(service.events(tenant,accepted.id(),0).stream().anyMatch(e -> "ERROR".equals(e.get("level"))));
            assertFalse(service.events(tenant,accepted.id(),0).toString().contains("secret must not"));
            service.cancel(tenant,accepted.id());
        });
    }

    @Test void commitsBoundedBatchesAndDoesNotLeakAnotherTenantsBom() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            Asset asset=new Asset();asset.setTenant(tenant);asset.setType(AssetType.APPLICATION);asset.setName("bounded fixture");asset.setIdentifier(UUID.randomUUID().toString());asset=assets.save(asset);
            SbomUpload upload=new SbomUpload();upload.setTenant(tenant);upload.setAsset(asset);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("bounded.json");upload=uploads.save(upload);
            for(int i=0;i<26;i++) {
                InventoryComponent c=new InventoryComponent();c.setTenant(tenant);c.setAsset(asset);c.setSbomUpload(upload);c.setPackageName("package-"+i);c.setVersion("1.0.0");c.setEcosystem("npm");c.setPurl("pkg:npm/package-"+i+"@1.0.0");components.save(c);
            }
            var bom=bom(tenant,upload.getId());var accepted=service.enqueue(tenant,bom.getId(),"ALL","test","MANUAL");
            service.batch(tenant);
            var first=service.list(tenant,bom.getId()).get(0);
            assertEquals(25,((Number)first.get("processed")).intValue());assertEquals("RUNNING",first.get("status"));
            service.batch(tenant);
            var done=service.list(tenant,bom.getId()).get(0);
            assertEquals(26,((Number)done.get("processed")).intValue());assertEquals("SUCCEEDED",done.get("status"));
            assertEquals(0,((Number)done.get("warnings")).intValue());
            assertEquals(26,jdbc.queryForObject("select count(*) from bom_evaluation_items where job_id=? and outcome='NO_MATCH'",Integer.class,accepted.id()));
            UUID selected=jdbc.queryForObject("select unit_id from bom_evaluation_items where job_id=? order by unit_id limit 1",UUID.class,accepted.id());
            var scoped=service.enqueueScope(tenant,new BomEvaluationService.ScopeRequest("COMPONENT",selected,"ALL"),"test");
            assertEquals(1,scoped.size());
            assertEquals(1,jdbc.queryForObject("select total from bom_evaluation_jobs where id=?",Integer.class,scoped.get(0).id()));
            service.cancel(tenant,scoped.get(0).id());
            Tenant other=new Tenant();other.setId(UUID.randomUUID());
            assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.list(other,bom.getId()));
            assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.events(other,accepted.id(),0));
        });
    }

    @Test void cryptoReevaluationUsesStoredRulesWithoutDuplicatingFindings() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            var bom=bom(tenant,null);bom.setBomType(BomType.CBOM);bom=boms.save(bom);
            var component=new CbomComponent();component.setTenant(tenant);component.setSourceBom(bom);
            component.setName("RSA fixture");component.setComponentFingerprint(UUID.randomUUID().toString());component.setAssetType(CbomAssetType.ALGORITHM);component.setPrimitive("RSA");component.setKeySize(1024);cryptoComponents.save(component);
            var accepted=service.enqueue(tenant,bom.getId(),"ALL","test","MANUAL");service.batch(tenant);
            var first=service.list(tenant,bom.getId()).get(0);
            assertEquals("SUCCEEDED",first.get("status"));
            assertTrue(((Number)first.get("findings_created")).intValue()>0);
            jdbc.update("update cbom_risk_findings set status='ACCEPTED' where tenant_id=? and cbom_component_id in (select id from cbom_components where source_bom_id=?)",tenant.getId(),bom.getId());
            var second=service.enqueue(tenant,bom.getId(),"CHANGED","test","MANUAL");service.batch(tenant);
            var again=service.list(tenant,bom.getId()).get(0);
            assertEquals("SUCCEEDED",again.get("status"));
            assertEquals(0,((Number)again.get("findings_created")).intValue());
            assertTrue(((Number)again.get("findings_updated")).intValue()>0);
            assertEquals(0,jdbc.queryForObject("select count(*) from cbom_risk_findings where tenant_id=? and cbom_component_id in (select id from cbom_components where source_bom_id=?) and status<>'ACCEPTED'",Integer.class,tenant.getId(),bom.getId()));
        });
    }

    @Test void aiDeclarationWithoutIdentityEvidenceRemainsUnknownAndDoesNotInventDeployment() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            var bom=bom(tenant,null);bom.setBomType(BomType.AI_BOM);bom=boms.save(bom);
            var source=new BomSource();source.setTenantId(tenant.getId());source.setBomType(BomType.AI_BOM);source.setCurrentBomId(bom.getId());source.setRevision(1);source=sources.save(source);
            bom.setSourceId(source.getId());bom=boms.save(bom);
            var resource=new AiBomDeclaredResource();resource.setTenantId(tenant.getId());resource.setBomId(bom.getId());resource.setSourceId(source.getId());resource.setName("Declared model");resource.setResourceKind(AiBomDeclaredResourceKind.MODEL);resource.setIdentityKind(AiBomDeclaredIdentityKind.SOURCE_SCOPED_REF);resource.setIdentityValue("fixture:"+UUID.randomUUID());resource.setFirstDeclaredAt(java.time.Instant.now());resource.setLastDeclaredAt(java.time.Instant.now());resource=aiResources.save(resource);
            int observed=jdbc.queryForObject("select count(*) from ai_security_artifacts where tenant_id=?",Integer.class,tenant.getId());
            service.enqueue(tenant,bom.getId(),"ALL","test","MANUAL");service.batch(tenant);
            var job=service.list(tenant,bom.getId()).get(0);
            assertEquals("SUCCEEDED",job.get("status"));
            assertTrue(((Number)job.get("warnings")).intValue()>0);
            assertEquals("UNKNOWN",jdbc.queryForObject("select outcome from bom_evaluation_items where job_id=?",String.class,job.get("id")));
            assertEquals(observed,jdbc.queryForObject("select count(*) from ai_security_artifacts where tenant_id=?",Integer.class,tenant.getId()));
            assertEquals(AiBomDeploymentState.UNVERIFIED,aiResources.findById(resource.getId()).orElseThrow().getDeploymentState());
        });
    }

    @Test void automaticIntakeCommitsWithIngestionAndRollsBackWithIt() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            UUID[] rolledBack={null};
            var transaction=new org.springframework.transaction.support.TransactionTemplate(manager);
            transaction.executeWithoutResult(status -> {
                var bom=bom(tenant,null);rolledBack[0]=bom.getId();
                events.publishEvent(new BomEvaluationRequested(tenant,bom.getId()));
                status.setRollbackOnly();
            });
            assertEquals(0,jdbc.queryForObject("select count(*) from bom_evaluation_jobs where bom_id=?",Integer.class,rolledBack[0]));
            UUID[] committed={null};
            transaction.executeWithoutResult(status -> {
                var bom=bom(tenant,null);committed[0]=bom.getId();events.publishEvent(new BomEvaluationRequested(tenant,bom.getId()));
            });
            var accepted=service.list(tenant,committed[0]).get(0);
            assertEquals("QUEUED",accepted.get("status"));
            service.cancel(tenant,(UUID)accepted.get("id"));
        });
    }

    private BomIngestionRecord bom(Tenant tenant,UUID upload) {
        var bom=new BomIngestionRecord();bom.setTenant(tenant);bom.setBomType(BomType.SBOM);bom.setSbomUploadId(upload);bom.setFormat(SbomFormat.CYCLONEDX);return boms.save(bom);
    }
}
