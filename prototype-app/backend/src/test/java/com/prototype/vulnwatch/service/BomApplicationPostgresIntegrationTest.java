package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.dto.BomSourceSelector;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.*;
import org.springframework.web.server.ResponseStatusException;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties={"app.runtime.role=api","app.security.api-key=test-api-key","app.tenancy.allow-header-tenant-selection=true","app.correlation.backfill-targets-on-startup=false","app.bom.evaluation.auto-on-ingest=true","app.bom.contribution-backfill.initial-delay-ms=600000"})
@org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named="run.postgres.it",matches="true")
class BomApplicationPostgresIntegrationTest {
    static final LocalPostgresTestDatabase.DatabaseConfig DB=LocalPostgresTestDatabase.provision("bom_application_binding");
    @DynamicPropertySource static void db(DynamicPropertyRegistry r) {r.add("DB_URL",DB::url);r.add("DB_USERNAME",DB::username);r.add("DB_PASSWORD",DB::password);}
    @Autowired BomApplicationService applications;
    @Autowired TenantService tenants;
    @Autowired TenantWorkRunner work;
    @Autowired BomIngestionOrchestrator ingestion;
    @Autowired BomInventoryReadService inventory;
    @Autowired BomEvaluationService evaluations;
    @Autowired ApplicationFindingsService applicationFindings;
    @Autowired com.prototype.vulnwatch.repo.AssetRepository assets;
    @Autowired com.prototype.vulnwatch.repo.FindingRepository findings;
    @Autowired com.prototype.vulnwatch.repo.VulnerabilityRepository vulnerabilities;
    @Autowired com.prototype.vulnwatch.repo.CbomRiskFindingRepository cryptoFindings;
    @Autowired com.prototype.vulnwatch.repo.BomComponentWorkflowRepository workflows;
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
    @Autowired org.springframework.test.web.servlet.MockMvc http;

    @Test void applicationHttpContractRequiresAuthenticationAndBindsWithinTheTenant() throws Exception {
        var tenant=tenants.getDefaultTenant();
        http.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/api/bom/applications"))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isUnauthorized());
        http.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/api/bom/applications").header("X-API-Key","test-api-key"))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isForbidden());
        String payload="{\"creationKey\":\""+UUID.randomUUID()+"\",\"name\":\"HTTP application\",\"bomType\":\"SBOM\",\"scope\":\"frontend\",\"source\":\"repo\"}";
        http.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/bom/applications/binding")
                .header("X-API-Key","test-api-key").header("X-Tenant-ID",tenant.getId().toString())
                .contentType("application/json").content(payload))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.assetName").value("HTTP application"))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.sourceId").isNotEmpty());
        http.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/api/bom/applications")
                .header("X-API-Key","test-api-key").header("X-Tenant-ID",tenant.getId().toString()))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$").isArray());
    }


    @Test void bindsAllBomTypesAndReplacesOnlyOneScopeWithStableApplicationIdentity() throws Exception {
        var tenant=tenants.getDefaultTenant();UUID key=UUID.randomUUID();
        var frontend=applications.bind(tenant,new BomApplicationService.Selection(null,key,"Scoutgrid",BomType.SBOM,"frontend","repo"));
        assertEquals(frontend,applications.bind(tenant,new BomApplicationService.Selection(null,key,"ignored rename",BomType.SBOM,"FRONTEND","repo")));
        var backend=applications.bind(tenant,new BomApplicationService.Selection(frontend.applicationId(),null,null,BomType.SBOM,"backend","repo"));
        var crypto=applications.bind(tenant,new BomApplicationService.Selection(frontend.applicationId(),null,null,BomType.CBOM,"cryptography","repo"));
        var ai=applications.bind(tenant,new BomApplicationService.Selection(frontend.applicationId(),null,null,BomType.AI_BOM,"ai","repo"));
        assertNotEquals(frontend.sourceId(),backend.sourceId());assertNotEquals(crypto.sourceId(),ai.sourceId());
        upload(tenant,frontend,BomType.SBOM,library("frontend-one","1.0.0"));
        upload(tenant,backend,BomType.SBOM,library("backend-one","1.0.0"));
        upload(tenant,crypto,BomType.CBOM,"{\"type\":\"cryptographic-asset\",\"bom-ref\":\"cert\",\"name\":\"Expired certificate\",\"cryptoProperties\":{\"assetType\":\"certificate\",\"certificateProperties\":{\"notValidAfter\":\"2020-01-01T00:00:00Z\"}}}");
        upload(tenant,ai,BomType.AI_BOM,"{\"type\":\"machine-learning-model\",\"bom-ref\":\"model-one\",\"name\":\"declared-model\",\"version\":\"1\"}");
        // Same serial number, changed contents: this is a new source version, not a duplicate.
        upload(tenant,frontend,BomType.SBOM,library("frontend-two","2.0.0"));
        assertEquals("UNCHANGED",upload(tenant,frontend,BomType.SBOM,library("frontend-two","2.0.0")).action());
        // Unresolved native packages and non-software declarations still appear as
        // dependency rows, and must also appear in the application total.
        work.runScoped(tenant,() -> {
            UUID bom=jdbc.queryForObject("select current_bom_id from bom_sources where id=?",UUID.class,frontend.sourceId());
            jdbc.update("insert into bom_components(id,tenant_id,bom_id,name,component_type,category,is_active) values(?,?,?,'native-document-only','framework','THIRD_PARTY',true)",UUID.randomUUID(),tenant.getId(),bom);
            jdbc.update("insert into bom_components(id,tenant_id,bom_id,name,component_type,category,is_active) values(?,?,?,'platform-document-only','platform','OS',true)",UUID.randomUUID(),tenant.getId(),bom);
        });
        work.runScoped(tenant,() -> {
            assertEquals(4,jdbc.queryForObject("select count(*) from bom_ingestion_records where asset_id=? and status='ACTIVE'",Integer.class,frontend.applicationId()));
            assertEquals(1,jdbc.queryForObject("select count(*) from bom_ingestion_records where asset_id=? and status='SUPERSEDED'",Integer.class,frontend.applicationId()));
            UUID cryptoId=jdbc.queryForObject("select c.id from cbom_components c join bom_sources s on s.current_bom_id=c.source_bom_id where s.id=? and c.active limit 1",UUID.class,crypto.sourceId());
            var original=cryptoFindings.findByTenant_IdAndComponent_IdIn(tenant.getId(),List.of(cryptoId)).stream().filter(f -> f.getStatus()==CbomFindingStatus.OPEN).findFirst().orElseThrow();
            CbomRiskFinding duplicate=new CbomRiskFinding();
            org.springframework.beans.BeanUtils.copyProperties(original,duplicate,"id","findingFingerprint","ruleId");
            duplicate.setFindingFingerprint(UUID.randomUUID().toString());duplicate.setRuleId("TEST-SECOND-FINDING");cryptoFindings.saveAndFlush(duplicate);
            UUID model=jdbc.queryForObject("select c.id from bom_components c join bom_sources s on s.current_bom_id=c.bom_id where s.id=? and c.component_type='machine-learning-model'",UUID.class,ai.sourceId());
            Vulnerability advisory=new Vulnerability();advisory.setExternalId("TEST-AI-"+UUID.randomUUID());advisory.setSource(VulnerabilitySource.NVD);advisory.setTitle("Observed model issue");advisory.setSeverity("HIGH");advisory.setLastModifiedAt(java.time.Instant.now());advisory=vulnerabilities.saveAndFlush(advisory);
            Finding observed=new Finding();observed.setTenant(tenant);observed.setAsset(assets.findById(frontend.applicationId()).orElseThrow());observed.setVulnerability(advisory);observed.setStatus(FindingStatus.OPEN);observed.setRiskScore(7.5);observed.setMatchedBy("observed-test-evidence");observed=findings.saveAndFlush(observed);
            for(int i=0;i<2;i++) { BomComponentWorkflow link=new BomComponentWorkflow();link.setTenant(tenant);link.setBomComponentId(model);link.setFindingId(observed.getId());workflows.saveAndFlush(link); }
            var app=inventory.getApplicationRisk(tenant).stream().filter(a -> a.assetId().equals(frontend.applicationId().toString())).findFirst().orElseThrow();
            assertEquals(6,app.totalComponents());assertEquals(1,app.declaredAiComponents());
            assertEquals(6,inventory.getBomComponentSummaries(tenant,0,100).stream().filter(c -> frontend.applicationId().toString().equals(c.assetId())).count());assertEquals(1,app.cryptoComponents());
            assertEquals(2,app.cryptoFindingCount());
            assertEquals(2,app.vulnerableComponents(),"Two crypto findings count once, and the linked AI component counts once");
            assertEquals(2,inventory.getBomComponentSummaries(tenant,0,100).stream().filter(c -> frontend.applicationId().toString().equals(c.assetId()) && c.vulnerable()).count());
            assertTrue(app.cryptoFindingCount()>0);assertTrue(app.riskScore()>0 && app.riskScore()<=10);
            assertEquals(Set.of("SBOM","CBOM","AI_BOM"),new HashSet<>(app.bomTypes()));
            assertNotEquals("EVALUATED",app.evaluationStatus());
            assertEquals(5,jdbc.queryForObject("select count(*) from bom_evaluation_jobs where bom_id in(select id from bom_ingestion_records where asset_id=?)",Integer.class,frontend.applicationId()));
        });
        work.runScoped(tenant,() -> {
            // Finish work explicitly so qualification covers the persisted result, not just enqueue.
            for(int i=0;i<10;i++) evaluations.batch(tenant);
            assertEquals(4,jdbc.queryForObject("select count(distinct j.bom_id) from bom_evaluation_jobs j join bom_ingestion_records b on b.id=j.bom_id where b.asset_id=? and b.status='ACTIVE' and j.status='SUCCEEDED'",Integer.class,frontend.applicationId()));
            // Exact packages with no candidate advisory are NO_MATCH, not a gap (BomEvaluationService), so this fixture evaluates clean.
            assertEquals("EVALUATED",inventory.getApplicationRisk(tenant).stream().filter(a -> a.assetId().equals(frontend.applicationId().toString())).findFirst().orElseThrow().evaluationStatus());
        });
        assertEquals(1,applications.list(tenant).stream().filter(a -> a.id().equals(frontend.applicationId())).count());
    }
    @Test void findingsUseApplicationIdEvenWhenTwoApplicationsHaveTheSameName() {
        var tenant=tenants.getDefaultTenant();
        var first=applications.bind(tenant,new BomApplicationService.Selection(null,UUID.randomUUID(),"Same display name",BomType.SBOM,"frontend","repo"));
        var second=applications.bind(tenant,new BomApplicationService.Selection(null,UUID.randomUUID(),"Same display name",BomType.SBOM,"frontend","repo"));
        work.runScoped(tenant,() -> {
            Vulnerability vulnerability=new Vulnerability();vulnerability.setExternalId("CVE-2099-"+UUID.randomUUID());vulnerability.setSource(VulnerabilitySource.NVD);
            vulnerability.setTitle("Fixture");vulnerability.setSeverity("HIGH");vulnerability.setCvssScore(7.5);vulnerability.setLastModifiedAt(java.time.Instant.now());
            vulnerability=vulnerabilities.saveAndFlush(vulnerability);
            for(var target:List.of(first,second)) {
                Finding finding=new Finding();finding.setTenant(tenant);finding.setAsset(assets.findById(target.applicationId()).orElseThrow());
                finding.setVulnerability(vulnerability);finding.setStatus(FindingStatus.OPEN);finding.setRiskScore(7.5);finding.setMatchedBy("qualification");findings.saveAndFlush(finding);
            }
        });
        var result=applicationFindings.list(tenant,first.applicationId(),0,1);
        assertEquals(1,result.totalItems());assertEquals(1,result.items().size());
        assertEquals(first.assetIdentifier(),result.items().get(0).assetIdentifier());
        assertThrows(ResponseStatusException.class,() -> applicationFindings.list(tenant,UUID.randomUUID(),0,50));
    }

    @Test void invalidScopeAndForeignApplicationCannotCreateAnApplication() {
        var tenant=tenants.getDefaultTenant();int before=applications.list(tenant).size();
        assertThrows(ResponseStatusException.class,() -> applications.bind(tenant,new BomApplicationService.Selection(null,UUID.randomUUID(),"invalid",BomType.SBOM,"../frontend","repo")));
        assertThrows(ResponseStatusException.class,() -> applications.bind(tenant,new BomApplicationService.Selection(UUID.randomUUID(),null,null,BomType.SBOM,"frontend","repo")));
        assertEquals(before,applications.list(tenant).size());
    }
    private String library(String name,String version) {return "{\"type\":\"library\",\"name\":\""+name+"\",\"version\":\""+version+"\",\"purl\":\"pkg:npm/"+name+"@"+version+"\"}";}
    private com.prototype.vulnwatch.dto.BomIngestionResultResponse upload(Tenant tenant,BomApplicationService.Binding target,BomType type,String component) throws Exception {
        String json="{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:00000000-0000-4000-8000-000000000001\",\"version\":1,\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"declared-frontend\",\"purl\":\"pkg:npm/declared-frontend@1.0.0\"}},\"components\":["+component+"]}";
        return work.runScopedChecked(tenant,() -> ingestion.ingestFromUpload(tenant,type,AssetType.APPLICATION,target.assetName(),target.assetIdentifier(),"fixture",json.getBytes(StandardCharsets.UTF_8),type+".json",new BomSourceSelector(target.sourceId(),null,BomSourceCompleteness.PARTIAL,Set.of(),"test")));
    }
}
