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
    @Autowired SourcePackageResolutionService sourcePackages;
    @Autowired com.fasterxml.jackson.databind.ObjectMapper mapper;
    @Autowired BomSourceMappingRepairService mappingRepair;
    @Autowired BomInventoryReadService reads;
    @Autowired TenantService tenants;
    @Autowired TenantSchemaExecutionService schemas;
    @Autowired BomIngestionRecordRepository boms;
    @Autowired AssetRepository assets;
    @Autowired BomComponentRepository documentComponents;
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

    @Test void duplicateOccurrencesUseTheirSameSourceExactClaimWithoutCrossingApplicationsOrNamespaces() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            Asset app=new Asset();app.setTenant(tenant);app.setType(AssetType.APPLICATION);app.setName("duplicate occurrences");app.setIdentifier(UUID.randomUUID().toString());app=assets.save(app);
            SbomUpload upload=new SbomUpload();upload.setTenant(tenant);upload.setAsset(app);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("occurrences.json");upload=uploads.save(upload);
            var document=bom(tenant,upload.getId());document.setAssetId(app.getId());boms.save(document);
            var source=new BomSource();source.setTenantId(tenant.getId());source.setAssetId(app.getId());source.setBomType(BomType.SBOM);source.setCurrentBomId(document.getId());source=sources.save(source);document.setSourceId(source.getId());boms.save(document);
            var component=new InventoryComponent();component.setTenant(tenant);component.setAsset(app);component.setSbomUpload(upload);component.setPackageName("shared");component.setVersion("1.0");component.setEcosystem("npm");component.setPurl("pkg:npm/%40scope/shared@1.0");component=components.save(component);
            List<BomComponent> entries=new ArrayList<>();
            for(String purl:List.of(component.getPurl(),component.getPurl(),"pkg:npm/%40other/shared@1.0")) {
                var entry=new BomComponent();entry.setTenant(tenant);entry.setBomId(document.getId());entry.setName("shared");entry.setVersion("1.0");entry.setPurl(purl);entries.add(documentComponents.save(entry));
            }
            UUID claim=UUID.randomUUID();
            jdbc.update("insert into bom_component_contributions(id,tenant_id,source_id,bom_id,bom_component_id,inventory_component_id,resolved_identity_key,contribution_state,authoritative_absence,first_contributed_at,last_contributed_at) values(?,?,?,?,?,?,?,'SUPPORTED',false,now(),now())",claim,tenant.getId(),source.getId(),document.getId(),entries.get(0).getId(),component.getId(),component.getPurl());
            // An invalid legacy cross-application pointer must not resolve the other namespace.
            Asset other=new Asset();other.setTenant(tenant);other.setType(AssetType.APPLICATION);other.setName("other app");other.setIdentifier(UUID.randomUUID().toString());other=assets.save(other);
            var foreign=new InventoryComponent();foreign.setTenant(tenant);foreign.setAsset(other);foreign.setSbomUpload(upload);foreign.setPackageName("shared");foreign.setVersion("1.0");foreign.setEcosystem("npm");foreign.setPurl(entries.get(2).getPurl());foreign=components.save(foreign);
            jdbc.update("insert into bom_component_contributions(id,tenant_id,source_id,bom_id,bom_component_id,inventory_component_id,resolved_identity_key,contribution_state,authoritative_absence,first_contributed_at,last_contributed_at) values(?,?,?,?,?,?,?,'SUPPORTED',false,now(),now())",UUID.randomUUID(),tenant.getId(),source.getId(),document.getId(),entries.get(2).getId(),foreign.getId(),foreign.getPurl());
            var full=service.enqueue(tenant,document.getId(),"ALL","test","MANUAL");
            assertEquals(1,jdbc.queryForObject("select total from bom_evaluation_jobs where id=?",Integer.class,full.id()),"Other application inventory must never enter this job");
            assertEquals(1,((Number)service.list(tenant,document.getId()).get(0).get("warnings")).intValue());
            assertEquals(entries.get(2).getPurl(),service.applicationWarnings(tenant,app.getId()).get(0).identity());
            service.cancel(tenant,full.id());
            var scoped=service.enqueueScope(tenant,new BomEvaluationService.ScopeRequest("COMPONENT",entries.get(1).getId(),"ALL"),"test");
            assertEquals(1,scoped.size());
            assertEquals(1,jdbc.queryForObject("select count(*) from bom_evaluation_items where job_id=?",Integer.class,scoped.get(0).id()));
            assertEquals(component.getId(),jdbc.queryForObject("select unit_id from bom_evaluation_items where job_id=?",UUID.class,scoped.get(0).id()));
            assertEquals(0,((Number)service.list(tenant,document.getId()).get(0).get("warnings")).intValue());
            service.cancel(tenant,scoped.get(0).id());
            jdbc.update("update bom_component_contributions set contribution_state='WITHDRAWN',withdrawn_at=now() where id=?",claim);
            var withdrawn=service.enqueueScope(tenant,new BomEvaluationService.ScopeRequest("COMPONENT",entries.get(1).getId(),"ALL"),"test");
            assertEquals(1,((Number)service.list(tenant,document.getId()).get(0).get("warnings")).intValue());
            service.cancel(tenant,withdrawn.get(0).id());
            assertEquals(3,documentComponents.findAll().stream().filter(e -> e.getBomId().equals(document.getId())).count());
        });
    }

    @Test void sourceReviewResolvesOnlyAfterItsSameApplicationVersionedDependenciesAreEvaluated() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            Asset app=new Asset();app.setTenant(tenant);app.setType(AssetType.APPLICATION);app.setName("source review");app.setIdentifier(UUID.randomUUID().toString());app=assets.save(app);
            SbomUpload upload=new SbomUpload();upload.setTenant(tenant);upload.setAsset(app);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("source-review.json");upload=uploads.save(upload);
            var document=bom(tenant,upload.getId());document.setAssetId(app.getId());document.setChecksumSha256("a".repeat(64));boms.save(document);
            BomSource source=new BomSource();source.setTenantId(tenant.getId());source.setAssetId(app.getId());source.setBomType(BomType.SBOM);source.setCurrentBomId(document.getId());source=sources.save(source);document.setSourceId(source.getId());boms.save(document);
            String sourcePurl="pkg:generic/example/integration@source",dependencyPurl="pkg:maven/org.example/sdk@1.0";
            UUID wrapper=null,dependency=null,wrapperEntry=null;
            for(String purl:List.of(sourcePurl,dependencyPurl)) {
                boolean own=purl.equals(sourcePurl);
                var component=new InventoryComponent();component.setTenant(tenant);component.setAsset(app);component.setSbomUpload(upload);component.setPackageName(own?"integration":"sdk");component.setVersion(own?"source":"1.0");component.setEcosystem(own?"generic":"maven");component.setPurl(purl);component=components.save(component);
                var entry=new BomComponent();entry.setTenant(tenant);entry.setBomId(document.getId());entry.setName(component.getPackageName());entry.setVersion(component.getVersion());entry.setPurl(purl);entry=documentComponents.save(entry);
                if(own) {wrapper=component.getId();wrapperEntry=entry.getId();} else dependency=component.getId();
            }
            var proof=mapper.createObjectNode();proof.put("schema","source-package-resolution-v1");proof.put("reviewedInput","SOURCE_AND_RETAINED_BOM");proof.put("reviewedBy","test-reviewer");proof.put("reviewedAt","2026-12-23T00:00:00Z");proof.put("bomChecksum","a".repeat(64));proof.put("declaredPurl",sourcePurl);proof.put("declaredVersion","source");proof.put("owningPackagePurl","pkg:maven/org.example/application@0.1.0");proof.putArray("dependencyPurls").add(dependencyPurl);
            proof.putArray("sourceFiles").addObject().put("path","src/Integration.java").put("sha256","b".repeat(64));proof.putObject("manifest").put("path","pom.xml").put("sha256","c".repeat(64));
            UUID evidence=UUID.randomUUID();
            jdbc.update("insert into bom_component_evidence(id,tenant_id,bom_component_id,bom_id,evidence_type,evidence_value,source_system,created_at) values(?,?,?,?,'SOURCE_PACKAGE_RESOLUTION',?,'LOCAL_SOURCE_REVIEW',now())",evidence,tenant.getId(),wrapperEntry,document.getId(),proof.toString());
            var job=service.enqueue(tenant,document.getId(),"ALL","test","MANUAL");service.batch(tenant);
            assertEquals("SUCCEEDED",jdbc.queryForObject("select status from bom_evaluation_jobs where id=?",String.class,job.id()));
            assertEquals("SOURCE_PACKAGE_RESOLVED",jdbc.queryForObject("select outcome from bom_evaluation_items where job_id=? and unit_id=?",String.class,job.id(),wrapper));
            assertEquals(0,((Number)service.list(tenant,document.getId()).get(0).get("warnings")).intValue());
            assertEquals(sourcePurl,jdbc.queryForObject("select purl from inventory_components where id=?",String.class,wrapper));
            String fingerprint=jdbc.queryForObject("select "+BomCorrelationStatus.fingerprintSql("c")+" from inventory_components c where id=?",String.class,wrapper);
            jdbc.update("update bom_evaluation_items set outcome='UNKNOWN' where job_id=?",job.id());
            assertTrue(sourcePackages.resolveCompletedSources(tenant,job.id()).isEmpty(),"An unknown SDK cannot resolve its wrapper");
            jdbc.update("update bom_evaluation_items set outcome='APPLICABLE' where job_id=? and unit_id=?",job.id(),dependency);
            assertEquals(1,sourcePackages.resolveCompletedSources(tenant,job.id()).size());
            assertEquals("APPLICABLE",jdbc.queryForObject("select outcome from bom_evaluation_items where job_id=? and unit_id=?",String.class,job.id(),dependency));
            jdbc.update("update bom_evaluation_items set outcome='UNKNOWN' where job_id=? and unit_id=?",job.id(),wrapper);
            proof.put("bomChecksum","d".repeat(64));jdbc.update("update bom_component_evidence set evidence_value=? where id=?",proof.toString(),evidence);
            assertTrue(sourcePackages.resolveCompletedSources(tenant,job.id()).isEmpty(),"Stale evidence must not resolve a wrapper");
            assertNotEquals(fingerprint,jdbc.queryForObject("select "+BomCorrelationStatus.fingerprintSql("c")+" from inventory_components c where id=?",String.class,wrapper));
            var foreign=new Tenant();foreign.setId(UUID.randomUUID());assertTrue(sourcePackages.resolveCompletedSources(foreign,job.id()).isEmpty());
        });
    }

    @Test void reassessmentRepairsVariantPointersWhileRetainingRowsAndExcludingNonSoftwareGaps() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            Asset app=new Asset();app.setTenant(tenant);app.setType(AssetType.APPLICATION);app.setName("mapping repair");app.setIdentifier(UUID.randomUUID().toString());app=assets.save(app);
            SbomUpload upload=new SbomUpload();upload.setTenant(tenant);upload.setAsset(app);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("repair.json");upload=uploads.save(upload);
            var document=bom(tenant,upload.getId());document.setAssetId(app.getId());boms.save(document);
            BomSource source=new BomSource();source.setTenantId(tenant.getId());source.setAssetId(app.getId());source.setBomType(BomType.SBOM);source.setCurrentBomId(document.getId());source=sources.save(source);
            document.setSourceId(source.getId());boms.save(document);
            List<UUID> entries=new ArrayList<>(),inventory=new ArrayList<>();
            for(String classifier:List.of("linux","macos")) {
                String purl="pkg:maven/example/native@1.0?classifier="+classifier+"&type=jar";
                var component=new InventoryComponent();component.setTenant(tenant);component.setAsset(app);component.setSbomUpload(upload);component.setPackageName("native");component.setEcosystem("maven");component.setVersion("1.0");component.setPurl(purl);component=components.save(component);inventory.add(component.getId());
                var entry=new BomComponent();entry.setTenant(tenant);entry.setBomId(document.getId());entry.setName("native");entry.setVersion("1.0");entry.setPurl(purl);entry=documentComponents.save(entry);entries.add(entry.getId());
            }
            var nonSoftware=new BomComponent();nonSoftware.setTenant(tenant);nonSoftware.setBomId(document.getId());nonSoftware.setName("hash metadata");nonSoftware.setComponentType("cryptographic-asset");documentComponents.save(nonSoftware);
            UUID retainedId=UUID.randomUUID();
            jdbc.update("insert into bom_component_contributions(id,tenant_id,source_id,bom_id,bom_component_id,inventory_component_id,resolved_identity_key,contribution_state,authoritative_absence,first_contributed_at,last_contributed_at) values(?,?,?,?,?,?,?,'SUPPORTED',false,'2020-01-01',now())",retainedId,tenant.getId(),source.getId(),document.getId(),entries.get(1),inventory.get(0),"old-key");
            var job=service.enqueue(tenant,document.getId(),"ALL","test","MANUAL");
            assertEquals(entries.get(0),jdbc.queryForObject("select bom_component_id from bom_component_contributions where id=?",UUID.class,retainedId));
            assertEquals(2,jdbc.queryForObject("select count(*) from bom_component_contributions where bom_id=?",Integer.class,document.getId()));
            assertEquals(0,mappingRepair.repairExactMappings(tenant,document.getId()));
            var foreign=new Tenant();foreign.setId(UUID.randomUUID());assertEquals(0,mappingRepair.repairExactMappings(foreign,document.getId()));
            assertEquals(0,((Number)service.list(tenant,document.getId()).get(0).get("warnings")).intValue());
            service.batch(tenant);
            assertEquals("SUCCEEDED",jdbc.queryForObject("select status from bom_evaluation_jobs where id=?",String.class,job.id()));
            assertEquals(2,jdbc.queryForObject("select count(*) from bom_evaluation_items where job_id=? and outcome='NO_MATCH'",Integer.class,job.id()));
            assertTrue(service.applicationWarnings(tenant,app.getId()).isEmpty());
        });
    }

    @Test void warningDetailsGroupIdenticalEvidenceAcrossBomsWithoutMergingVariantsOrTenants() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            Asset app=new Asset();app.setTenant(tenant);app.setName("warning fixture");app.setIdentifier(UUID.randomUUID().toString());app.setType(AssetType.APPLICATION);app=assets.save(app);
            UUID appId=app.getId();
            SbomUpload upload=new SbomUpload();upload.setTenant(tenant);upload.setAsset(app);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("warnings.json");upload=uploads.save(upload);
            for(String variant:List.of("linux","macos")) {
                InventoryComponent c=new InventoryComponent();c.setTenant(tenant);c.setAsset(app);c.setSbomUpload(upload);c.setPackageName("native-lib");c.setPurl("pkg:maven/example/native-lib@1.0?classifier="+variant);c.setVersion("1.0");c.setEcosystem("maven");components.save(c);
            }
            for(BomType type:List.of(BomType.SBOM,BomType.AI_BOM)) {
                var document=bom(tenant,upload.getId());document.setAssetId(appId);document.setBomType(type);boms.save(document);
                BomComponent c=new BomComponent();c.setTenant(tenant);c.setBomId(document.getId());c.setName("orphan");c.setVersion("2.0");c.setPurl("pkg:generic/orphan@2.0");documentComponents.save(c);
                var job=service.enqueue(tenant,document.getId(),"ALL","test","MANUAL");
                jdbc.update("update bom_evaluation_items set status='DONE',outcome='UNKNOWN' where job_id=?",job.id());
                jdbc.update("update bom_evaluation_jobs set status='SUCCEEDED',completed_at=now(),warnings=3 where id=?",job.id());
            }
            var warnings=service.applicationWarnings(tenant,appId);
            assertEquals(3,warnings.size());
            assertTrue(warnings.stream().allMatch(w -> w.occurrences()==2 && w.bomTypes().equals(List.of("AI_BOM","SBOM"))));
            assertEquals(2,warnings.stream().filter(w -> w.reasonCode().equals("UNKNOWN_APPLICABILITY")).count());
            assertEquals(1,warnings.stream().filter(w -> w.reasonCode().equals("UNMAPPED_COMPONENTS")).count());
            var foreign=new Tenant();foreign.setId(UUID.randomUUID());
            assertThrows(org.springframework.web.server.ResponseStatusException.class,() -> service.applicationWarnings(foreign,appId));
            // New pending evaluations replace old warning snapshots, rather than mixing run history.
            var pending=service.enqueueScope(tenant,new BomEvaluationService.ScopeRequest("APPLICATION",appId,"ALL"),"test");
            try { assertEquals(1,service.applicationWarnings(tenant,appId).size()); }
            finally { pending.forEach(job -> service.cancel(tenant,job.id())); }
        });
    }

    @Test void applicationStatusRequiresCompleteCoverageAndKeepsTenantBoundaries() {
        var tenant=tenants.getDefaultTenant();
        schemas.run(tenant,() -> {
            Asset app=new Asset();app.setTenant(tenant);app.setName("assessment fixture");app.setIdentifier(UUID.randomUUID().toString());app.setType(AssetType.APPLICATION);app=assets.save(app);
            UUID appId=app.getId();
            var first=bom(tenant,null);first.setAssetId(appId);boms.save(first);
            var second=bom(tenant,null);second.setAssetId(appId);boms.save(second);
            assertEquals(2,service.applicationStatus(tenant,appId).activeBomCount());
            assertNull(service.applicationStatus(tenant,appId).lastAssessedAt());
            var accepted=service.enqueueScope(tenant,new BomEvaluationService.ScopeRequest("APPLICATION",appId,"ALL"),"test");
            assertEquals(2,accepted.size());
            assertEquals(accepted,service.enqueueScope(tenant,new BomEvaluationService.ScopeRequest("APPLICATION",appId,"ALL"),"test"));
            assertEquals(2,service.applicationStatus(tenant,appId).jobs().size());
            jdbc.update("update bom_evaluation_jobs set status='SUCCEEDED',completed_at='2026-11-01T10:00:00Z' where id=?",accepted.get(0).id());
            assertNull(service.applicationStatus(tenant,appId).lastAssessedAt());
            jdbc.update("update bom_evaluation_jobs set status='SUCCEEDED',completed_at='2026-11-02T10:00:00Z' where id=?",accepted.get(1).id());
            assertEquals("2026-11-01T10:00:00Z",service.applicationStatus(tenant,appId).lastAssessedAt());
            // A later partial evaluation does not replace the full coverage timestamp.
            var partial=service.enqueue(tenant,first.getId(),"UNRESOLVED","test","MANUAL");
            jdbc.update("update bom_evaluation_jobs set status='SUCCEEDED',completed_at=now() where id=?",partial.id());
            assertEquals("2026-11-01T10:00:00Z",service.applicationStatus(tenant,appId).lastAssessedAt());
            var foreign=new Tenant();foreign.setId(UUID.randomUUID());
            assertThrows(org.springframework.web.server.ResponseStatusException.class,() -> service.applicationStatus(foreign,appId));
            assertThrows(org.springframework.web.server.ResponseStatusException.class,() -> service.applicationStatus(tenant,UUID.randomUUID()));
        });
    }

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
        var bom=new BomIngestionRecord();bom.setTenant(tenant);bom.setBomType(BomType.SBOM);bom.setSbomUploadId(upload);bom.setFormat(SbomFormat.CYCLONEDX);
        if(upload!=null) uploads.findById(upload).ifPresent(value -> bom.setAssetId(value.getAsset().getId()));
        return boms.save(bom);
    }
}
