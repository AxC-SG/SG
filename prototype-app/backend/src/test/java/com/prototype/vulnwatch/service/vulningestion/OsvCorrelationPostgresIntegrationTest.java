package com.prototype.vulnwatch.service.vulningestion;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.service.*;
import com.prototype.vulnwatch.support.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

@PostgresIntegrationTest
class OsvCorrelationPostgresIntegrationTest {
    static final LocalPostgresTestDatabase.DatabaseConfig DB=LocalPostgresTestDatabase.provision("osv_correlation");
    @DynamicPropertySource static void db(DynamicPropertyRegistry r){PostgresITSupport.registerDatabaseProperties(r,DB);}
    @Autowired OsvPlatformService osv;
    @Autowired VulnerabilitySyncRunService runs;
    @Autowired RestTemplate rest;
    @Autowired ApplicationContext context;
    @Autowired JdbcTemplate jdbc;
    @Autowired TenantService tenants;
    @Autowired TenantWorkRunner work;
    @Autowired BomApplicationService applications;
    @Autowired BomIngestionOrchestrator ingestion;
    @Autowired FindingComponentRecomputeService recompute;
    @Autowired BomInventoryReadService read;
    @Test void reviewedPackageRangesMatchAffectedVersionsAndExcludePatchedVersions() throws Exception { verifySource("OSV"); }
    @Test void githubReviewedOsvFormatArchivePublishesThroughTheSamePipeline() throws Exception { verifySource("GHSA"); }
    @Test void legacyNullAffectedSnapshotPublishesWithoutRewritingTheReviewedRow() {
        TenantContext.runAsPlatform(()->{
            var run=runs.createRunningRun("OSV");
            UUID id=UUID.randomUUID();
            var payload=new LinkedHashMap<String,Object>();
            payload.put("id",id);payload.put("osv_id","OSV-no-affected-fixture");
            payload.put("ecosystem","UNKNOWN");payload.put("package_name","OSV-no-affected-fixture");
            payload.put("summary",null);payload.put("affected_ranges",null);
            payload.put("osv_data",Map.of("id","OSV-no-affected-fixture"));payload.put("source","osv");
            try {
                context.getBean(IntelligenceStagingService.class).append("OSV","OSV-no-affected-fixture",null,"osv",payload,"VALID");
                var pkg=com.prototype.vulnwatch.client.http.OsvApiClient.OsvPackage.builder()
                        .ecosystem("npm").name("p".repeat(281)).build();
                var affected=new com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected();affected.setPackage_info(pkg);
                var range=new com.prototype.vulnwatch.client.http.OsvApiClient.OsvRange();range.setType("SEMVER");
                range.setEvents(List.of(new com.prototype.vulnwatch.client.http.OsvApiClient.OsvEvent("0",null,null),
                        new com.prototype.vulnwatch.client.http.OsvApiClient.OsvEvent(null,"1.2.0",null)));
                affected.setRanges(List.of(range));
                var record=com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability.builder()
                        .id("OSV-long-fields-fixture").summary("Source title ".repeat(100)).affected(List.of(affected))
                        .severity(List.of(new com.prototype.vulnwatch.client.http.OsvApiClient.OsvSeverity("CVSS_V3","CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")))
                        .modified(java.time.Instant.parse("2026-12-01T00:00:00Z")).build();
                osv.saveOsvAdvisory(pkg.getEcosystem(),pkg.getName(),record);
                runs.completeRun(run,"completed",2,2,0,0,null);
            } finally {IntelligenceWriteContext.endRun(run.getId());}
            String frozen=jdbc.queryForObject("select payload::text from platform.intelligence_staged_records where sync_run_id=? and kind='OSV' and external_id='OSV-no-affected-fixture'",String.class,run.getId());
            ReviewedIntelligenceTestSupport.publishAll(context);
            assertEquals("[]",jdbc.queryForObject("select affected_ranges::text from platform.osv_advisories where id=?",String.class,id));
            assertEquals("OSV-no-affected-fixture",jdbc.queryForObject("select summary from platform.osv_advisories where id=?",String.class,id));
            assertEquals(frozen,jdbc.queryForObject("select payload::text from platform.intelligence_staged_records where sync_run_id=? and kind='OSV' and external_id='OSV-no-affected-fixture'",String.class,run.getId()));
            assertEquals("Source title ".repeat(100).trim(),jdbc.queryForObject("select o.title from platform.vulnerability_intel_observations o join platform.vulnerabilities v on v.id=o.vulnerability_id where v.external_id='OSV-LONG-FIELDS-FIXTURE'",String.class));
            assertEquals("Source title ".repeat(100).substring(0,500),jdbc.queryForObject("select title from platform.vulnerabilities where external_id='OSV-LONG-FIELDS-FIXTURE'",String.class));
            assertEquals(281,jdbc.queryForObject("select length(package_name) from platform.vulnerability_targets t join platform.vulnerabilities v on v.id=t.vulnerability_id where v.external_id='OSV-LONG-FIELDS-FIXTURE'",Integer.class));
            assertEquals(9.8,jdbc.queryForObject("select cvss_v3_score from platform.osv_advisories where osv_id='OSV-long-fields-fixture'",Double.class));
            return null;
        });
    }
    @Test
    @org.springframework.security.test.context.support.WithMockUser(roles="PLATFORM_OWNER")
    void malformedTailRetainsOnlyCommittedBatchesAndNeverCompletesTheRun() throws Exception {
        var bytes = new java.io.ByteArrayOutputStream();
        try(var zip = new java.util.zip.ZipOutputStream(bytes)) {
            for(int i=0;i<101;i++) {
                zip.putNextEntry(new java.util.zip.ZipEntry("record-"+i+".json"));
                String json = i==100 ? "{\"id\":\"bad-record\"}"
                        : "{\"id\":\"OSV-atomic-"+i+"\",\"modified\":\"2026-12-01T00:00:00Z\"}";
                zip.write(json.getBytes(java.nio.charset.StandardCharsets.UTF_8));zip.closeEntry();
            }
        }
        var archive = java.nio.file.Files.createTempFile("osv-atomic-", ".zip");
        java.nio.file.Files.write(archive, bytes.toByteArray());
        String sha = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray()));
        TenantContext.runAsPlatform(() -> {
            var queued=runs.prepareQueuedRun("OSV",List.of("OSV"),Map.of("triggerMode","checksum-pinned-public-baseline","archiveSha256",sha));
            var claimed=runs.markRunningIfQueued(queued.run().getId()).orElseThrow();
            try(var owned=runs.openAttempt(claimed)) {
                assertThrows(java.io.IOException.class, () -> context.getBean(OsvArchiveImportService.class).importArchive(claimed,archive,sha));
            }
            assertEquals("failed",jdbc.queryForObject("select status from platform.sync_runs where id=?",String.class,claimed.getId()));
            assertEquals(100,jdbc.queryForObject("select fetched from platform.feed_run_checkpoints where run_id=?",Integer.class,claimed.getId()));
            assertEquals(100,jdbc.queryForObject("select count(*) from platform.intelligence_staged_records where sync_run_id=? and kind='OBSERVATION'",Integer.class,claimed.getId()));
            assertEquals(0,jdbc.queryForObject("select count(*) from platform.intelligence_published_runs where sync_run_id=?",Integer.class,claimed.getId()));
            assertDoesNotThrow(()->runs.resumeCheckpointedRun(claimed.getId()));
            assertEquals("queued",jdbc.queryForObject("select status from platform.sync_runs where id=?",String.class,claimed.getId()));
            // Simulate the legacy remote replay that appended evidence beyond the archive checkpoint.
            var replay=runs.markRunningIfQueued(claimed.getId()).orElseThrow();
            try(var owned=runs.openAttempt(replay)) {
                context.getBean(IntelligenceStagingService.class).append("OSV","uncheckpointed-tail",null,"osv",Map.of(),"VALID");
                runs.completeRun(replay,"failed",100,100,0,1,"Legacy replay fixture");
            }
            assertThrows(IllegalArgumentException.class,()->runs.resumeCheckpointedRun(claimed.getId()));
            return null;
        });
        java.nio.file.Files.deleteIfExists(archive);
    }

    private void verifySource(String source) throws Exception {
        var datasetRest = new RestTemplate();
        var server=MockRestServiceServer.bindTo(datasetRest).build();
        // OSV republishes GitHub advisories, which the GHSA feed owns, so the OSV archive fixture has its own ID.
        String fixture = """
            {"id":"%s","aliases":["CVE-2026-999991"],"summary":"Range regression",
             "modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"cross-spawn"},
             "ranges":[{"type":"SEMVER","events":[{"introduced":"7.0.0"},{"fixed":"7.1.0"}]}]}]}
            """.formatted("GHSA".equals(source) ? "GHSA-test-abcd-1234" : "OSV-test-abcd-1234");
        var bytes=new java.io.ByteArrayOutputStream();
        try(var zip=new java.util.zip.ZipOutputStream(bytes)) {
            zip.putNextEntry(new java.util.zip.ZipEntry("record.json"));
            zip.write(fixture.getBytes(java.nio.charset.StandardCharsets.UTF_8));zip.closeEntry();
        }
        var archive = java.nio.file.Files.createTempFile("osv-regression-", ".zip");
        java.nio.file.Files.write(archive, bytes.toByteArray());
        String sha = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray()));
        TenantContext.runAsPlatform(()->{
            var queued=runs.prepareQueuedRun(source,List.of(source));var claimed=runs.markRunningIfQueued(queued.run().getId()).orElseThrow();
            try(var owned=runs.openAttempt(claimed)){try { context.getBean(OsvArchiveImportService.class).importArchive(claimed,archive,sha); } catch (Exception failure) { throw new RuntimeException(failure); }}
            assertEquals("completed",jdbc.queryForObject("select status from platform.sync_runs where id=?",String.class,claimed.getId()));
            ReviewedIntelligenceTestSupport.publishAll(context);return null;
        });
        java.nio.file.Files.deleteIfExists(archive);
        var tenant=tenants.getDefaultTenant();
        var binding=applications.bind(tenant,new BomApplicationService.Selection(null,UUID.randomUUID(),"Cross-spawn range regression",BomType.SBOM,"test","offline-ghsa"));
        var mapper=context.getBean(com.fasterxml.jackson.databind.ObjectMapper.class);var bom=mapper.createObjectNode();
        bom.put("bomFormat","CycloneDX");bom.put("specVersion","1.6");bom.put("version",1);var components=bom.putArray("components");
        for(String version:List.of("7.0.6","7.1.0","7.1.1","6.0.7","6.0.8")) {
            var c=components.addObject();c.put("type","library");c.put("name","cross-spawn");c.put("version",version);c.put("purl","pkg:npm/cross-spawn@"+version);
        }
        work.runScopedChecked(tenant,()->ingestion.ingestFromUpload(tenant,BomType.SBOM,AssetType.APPLICATION,binding.assetName(),binding.assetIdentifier(),"fixture",mapper.writeValueAsBytes(bom),"cross-spawn.json",new com.prototype.vulnwatch.dto.BomSourceSelector(binding.sourceId(),null,BomSourceCompleteness.PARTIAL,Set.of(),"test")));
        work.runScoped(tenant,()->{
            var ids=jdbc.queryForList("select id from inventory_components where tenant_id=? and asset_id=?",UUID.class,tenant.getId(),binding.applicationId());
            recompute.recomputeOnSoftwareDeltaBatch(tenant.getId(),ids);
            for(var expected:Map.of("7.0.6",1,"7.1.0",0,"7.1.1",0,"6.0.7",0,"6.0.8",0).entrySet()) {
                assertEquals(expected.getValue(),jdbc.queryForObject("""
                    select count(*) from component_vulnerability_states s
                    join inventory_components c on c.id=s.component_id and c.tenant_id=s.tenant_id
                    where s.tenant_id=? and c.asset_id=? and c.version=? and s.applicability_state='APPLICABLE'
                    """,Integer.class,tenant.getId(),binding.applicationId(),expected.getKey()),expected.getKey());
                UUID inventoryId=jdbc.queryForObject("select id from inventory_components where tenant_id=? and asset_id=? and version=?",UUID.class,tenant.getId(),binding.applicationId(),expected.getKey());
                assertEquals(expected.getValue(),read.getComponentDetail(tenant,inventoryId).totalCveCount(),"inventory detail "+expected.getKey());
                UUID documentId=jdbc.queryForObject("select c.id from bom_components c join bom_ingestion_records b on b.id=c.bom_id where b.tenant_id=? and b.asset_id=? and c.version=? and c.is_active",UUID.class,tenant.getId(),binding.applicationId(),expected.getKey());
                var documentDetail=read.getComponentDetail(tenant,documentId);
                assertEquals(documentId.toString(),documentDetail.componentId());
                assertEquals(expected.getValue(),documentDetail.totalCveCount(),"BOM document detail "+expected.getKey());
                assertEquals(expected.getValue().intValue(),documentDetail.cves().size());
            }
        });
    }
}
