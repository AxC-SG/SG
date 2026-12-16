package com.prototype.vulnwatch.packageintel;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.service.*;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties={"app.runtime.role=api","app.security.api-key=test-api-key","app.security.creator-key=test-creator-key","app.tenancy.allow-header-tenant-selection=true","app.correlation.backfill-targets-on-startup=false","app.package-intelligence.bootstrap=true","app.package-intelligence.fetch-gap-ms=0","app.bom.contribution-backfill.initial-delay-ms=600000"})
@org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named="run.postgres.it",matches="true")
class PackageIntelligencePostgresIntegrationTest {
    static final LocalPostgresTestDatabase.DatabaseConfig DB=LocalPostgresTestDatabase.provision("package_intelligence_integration");
    @DynamicPropertySource static void db(DynamicPropertyRegistry r){r.add("DB_URL",DB::url);r.add("DB_USERNAME",DB::username);r.add("DB_PASSWORD",DB::password);}
    @Autowired TenantService tenants;
    @Autowired TenantWorkRunner work;
    @Autowired BomApplicationService applications;
    @Autowired BomIngestionOrchestrator ingestion;
    @Autowired TenantPackageIntelligenceService service;
    @Autowired PackagePlatformStore platform;
    @Autowired PackageRefreshService refreshes;
    @Autowired PackageAdvisoryStagingService advisoryStaging;
    @Autowired SoftwareIdentityReadService softwareRead;
    @Autowired org.springframework.context.ApplicationContext context;
    @Autowired VulnerabilitySourceFilterConfigService sourcePolicy;
    @Autowired FindingComponentRecomputeService recompute;
    @Autowired TenantSchemaMigrationService provisioning;
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
    @Autowired org.springframework.test.web.servlet.MockMvc http;
    @Autowired com.fasterxml.jackson.databind.ObjectMapper mapper;
    UUID component(Tenant tenant) throws Exception {return component(tenant,"example","1");}
    UUID component(Tenant tenant,String packageName,String version) throws Exception { return component(tenant,packageName,version,false); }
    UUID component(Tenant tenant,String packageName,String version,boolean fork) throws Exception {
        var binding=applications.bind(tenant,new BomApplicationService.Selection(null,UUID.randomUUID(),"Package test",BomType.SBOM,"frontend","repo"));
        String json="{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,\"components\":[{\"type\":\"library\",\"name\":\"example\",\"version\":\"1\",\"purl\":\"pkg:npm/example@1\"}]}";
        json=json.replace("example",packageName).replace("\"1\"", "\""+version+"\"").replace("@1\"","@"+version+"\"");
        if(fork) {
            var root=(com.fasterxml.jackson.databind.node.ObjectNode)mapper.readTree(json);
            var node=(com.fasterxml.jackson.databind.node.ObjectNode)root.path("components").get(0);
            node.putObject("pedigree").putArray("ancestors").addObject().put("name",packageName);
            node.putArray("externalReferences").addObject().put("type","distribution").put("url","https://registry.npmjs.org/"+packageName+"/-/"+packageName+"-"+version+".tgz");
            json=mapper.writeValueAsString(root);
        }
        final byte[] content=json.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        work.runScopedChecked(tenant,() -> ingestion.ingestFromUpload(tenant,BomType.SBOM,AssetType.APPLICATION,binding.assetName(),binding.assetIdentifier(),"fixture",content,"test.json",new com.prototype.vulnwatch.dto.BomSourceSelector(binding.sourceId(),null,BomSourceCompleteness.PARTIAL,Set.of(),"test")));
        return work.runScoped(tenant,()->jdbc.queryForObject("select id from inventory_components where tenant_id=? and asset_id=?",UUID.class,tenant.getId(),binding.applicationId()));
    }
    @Test void freshTenantReceivesTheModuleAndCannotReadAnExistingTenantsComponent() throws Exception {
        var first=tenants.getDefaultTenant();UUID foreign=component(first);
        var second=TenantContext.runAsPlatform(()->{
            String slug="package-"+UUID.randomUUID().toString().substring(0,8);
            var created=tenants.createTenant("Package isolated tenant",slug,"ENTERPRISE",null);
            provisioning.provisionNewTenant(created);return created;
        });
        assertFalse(service.policy(second).enabled());
        work.runScoped(second,()->assertTrue(Boolean.TRUE.equals(jdbc.queryForObject("select to_regclass('package_refresh_jobs') is not null",Boolean.class))));
        assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.component(second,foreign,false));
    }
    @Test void defaultDenyPolicyAndRevocationFenceExternalDemand() throws Exception {
        Tenant tenant=tenants.getDefaultTenant();UUID component=component(tenant);
        assertEquals("UNSUPPORTED",service.component(tenant,component,true).state());
        var previous=service.policy(tenant);
        var allowed=service.policy(tenant,new TenantPackageIntelligenceService.Policy(true,List.of("pkg:npm/example@"),previous.revision()),"test");
        platform.settings(true,false,"test");
        assertEquals("PENDING",service.component(tenant,component,true).state());
        var workItem=platform.claim();assertNotNull(workItem);assertTrue(service.hasDemand(tenant,workItem.packageId()));
        platform.publish(workItem,mapper.readTree("{\"version\":{\"licenses\":[\"MIT\"]},\"warnings\":[]}"));
        assertEquals("ENRICHED",service.component(tenant,component,false).state());
        var statuses=service.statuses(tenant,List.of(component,UUID.randomUUID()));
        assertEquals(1,statuses.size());assertEquals("ENRICHED",statuses.get(0).state());
        service.scan(tenant);
        work.runScoped(tenant,()->assertEquals(1,jdbc.queryForObject("select count(*) from package_assessments where tenant_id=? and component_id=?",Integer.class,tenant.getId(),component)));
        service.policy(tenant,new TenantPackageIntelligenceService.Policy(false,List.of(),allowed.revision()),"test");
        assertFalse(service.hasDemand(tenant,workItem.packageId()));
        assertEquals("UNSUPPORTED",service.component(tenant,component,false).state());
        assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.policy(tenant,allowed,"stale writer"));
    }
    @Test void automaticRegistryProvenanceAllowsPublicPackagesButExclusionsAndForksRevokeDemand() throws Exception {
        Tenant tenant=TenantContext.runAsPlatform(()->{
            var created=tenants.createTenant("Automatic package tenant","auto-"+UUID.randomUUID().toString().substring(0,8),"ENTERPRISE",null);
            provisioning.provisionNewTenant(created);return created;
        });
        UUID component=component(tenant,"auto-public-fixture","1.0.0");
        work.runScoped(tenant,()->jdbc.update("""
            update bom_components set external_references='[{"type":"distribution","url":"https://registry.npmjs.org/auto-public-fixture/-/auto-public-fixture-1.0.0.tgz"}]'::jsonb
            where tenant_id=? and id in(select bom_component_id from bom_component_contributions where tenant_id=? and inventory_component_id=?)
            """,tenant.getId(),tenant.getId(),component));
        var previous=service.policy(tenant);
        var policy=service.policy(tenant,new TenantPackageIntelligenceService.Policy(true,List.of(),previous.revision(),true,List.of()),"test");
        platform.settings(true,false,"test");
        assertEquals("PENDING",service.component(tenant,component,true).state());
        UUID packageId=work.runScoped(tenant,()->jdbc.queryForObject("select package_id from component_package_mappings where tenant_id=? and component_id=?",UUID.class,tenant.getId(),component));
        assertTrue(service.hasDemand(tenant,packageId));
        work.runScoped(tenant,()->jdbc.update("""
            update bom_components set properties='[{"name":"internal:fork","value":"true"}]'::jsonb
            where tenant_id=? and id in(select bom_component_id from bom_component_contributions where tenant_id=? and inventory_component_id=?)
            """,tenant.getId(),tenant.getId(),component));
        assertFalse(service.hasDemand(tenant,packageId));
        assertEquals("UNSUPPORTED",service.component(tenant,component,true).state());
        assertEquals("UNSUPPORTED",service.statuses(tenant,List.of(component)).get(0).state());
        work.runScoped(tenant,()->jdbc.update("update bom_components set properties='[]'::jsonb where tenant_id=?",tenant.getId()));
        assertTrue(service.hasDemand(tenant,packageId));
        var denied=service.policy(tenant,new TenantPackageIntelligenceService.Policy(true,List.of("pkg:npm/auto-public-fixture@"),policy.revision(),true,List.of("pkg:npm/auto-public-fixture@")),"test");
        UUID fork=component(tenant,"auto-fork-fixture","1.0.0",true);
        assertEquals("UNSUPPORTED",service.component(tenant,fork,true).state());
        assertTrue(denied.automaticPublic());
        assertFalse(service.hasDemand(tenant,packageId));
        assertEquals("UNSUPPORTED",service.component(tenant,component,true).state());
    }
    @Test void scopeRefreshSnapshotsMembershipDeduplicatesAndSupportsCancellation() throws Exception {
        Tenant tenant=tenants.getDefaultTenant();UUID component=component(tenant);
        UUID application=work.runScoped(tenant,()->jdbc.queryForObject("select asset_id from inventory_components where tenant_id=? and id=?",UUID.class,tenant.getId(),component));
        var first=refreshes.enqueue(tenant,"application",application,"test");UUID id=(UUID)first.get("id");
        assertEquals(id,refreshes.enqueue(tenant,"application",application,"test").get("id"));
        assertEquals(1L,((Number)first.get("total")).longValue());
        refreshes.process(tenant);var result=refreshes.job(tenant,id);
        assertEquals("SUBMITTED",result.get("state"));assertEquals(1L,((Number)result.get("processed")).longValue());
        var next=refreshes.enqueue(tenant,"application",application,"test");UUID nextId=(UUID)next.get("id");assertNotEquals(id,nextId);
        refreshes.cancel(tenant,nextId);refreshes.process(tenant);assertEquals("CANCELLED",refreshes.job(tenant,nextId).get("state"));
        assertThrows(org.springframework.web.server.ResponseStatusException.class,()->refreshes.job(tenant,UUID.randomUUID()));
    }
    @Test void advisoryEvidenceStagesOnceWithCanonicalAliasAndExactVersionTarget() throws Exception {
        platform.settings(true,false,"test");
        UUID id=platform.demand(new PackageCoordinate("NPM","advisory-fixture","1.2.3"));var item=platform.claim();assertNotNull(item);assertEquals(id,item.packageId());
        platform.publish(item,mapper.readTree("{\"advisories\":[{\"advisoryKey\":{\"id\":\"GHSA-aaaa-bbbb-cccc\"},\"aliases\":[\"CVE-2026-99999\"],\"title\":\"Fixture advisory\",\"cvss3Score\":7.5,\"cvss3Vector\":\"CVSS:3.1/AV:N\"}]}"));
        var staged=TenantContext.runAsPlatform(()->advisoryStaging.stage(id,"test"));
        assertEquals("STAGED_FOR_REVIEW",staged.get("status"));
        assertEquals(staged.get("runId"),TenantContext.runAsPlatform(()->advisoryStaging.stage(id,"test")).get("runId"));
        TenantContext.runAsPlatform(()->{
            assertEquals(1,jdbc.queryForObject("select count(*) from platform.intelligence_staged_records where sync_run_id=? and kind='OBSERVATION' and external_id='CVE-2026-99999'",Integer.class,staged.get("runId")));
            assertEquals(1,jdbc.queryForObject("select count(*) from platform.intelligence_staged_records where sync_run_id=? and kind='TARGET' and payload->>'version_exact'='1.2.3' and validation='VALID'",Integer.class,staged.get("runId")));
            assertEquals(1,jdbc.queryForObject("select count(*) from platform.intelligence_staged_records where sync_run_id=? and kind='ALIAS'",Integer.class,staged.get("runId")));
            return null;
        });
        TenantContext.runAsPlatform(()->{com.prototype.vulnwatch.support.ReviewedIntelligenceTestSupport.publishAll(context);return null;});
        var tenant=tenants.getDefaultTenant();UUID affected=component(tenant,"advisory-fixture","1.2.3"),unaffected=component(tenant,"advisory-fixture","1.2.4");
        work.runScoped(tenant,()->{
            var request=new com.prototype.vulnwatch.dto.VulnerabilitySourceFilterConfigRequest(true,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null);
            sourcePolicy.save(tenant,"deps-dev",request);
            recompute.recomputeOnSoftwareDeltaBatch(tenant.getId(),List.of(affected,unaffected));
            assertEquals(1,jdbc.queryForObject("select count(*) from component_vulnerability_states where tenant_id=? and component_id=? and applicability_state='APPLICABLE'",Integer.class,tenant.getId(),affected));
            assertEquals(0,jdbc.queryForObject("select count(*) from component_vulnerability_states where tenant_id=? and component_id=? and applicability_state='APPLICABLE'",Integer.class,tenant.getId(),unaffected));
        });
        UUID guarded=platform.demand(new PackageCoordinate("NPM","guarded-fixture","1"));var guardedWork=platform.claim();assertNotNull(guardedWork);assertEquals(guarded,guardedWork.packageId());
        platform.publish(guardedWork,mapper.readTree("{\"advisories\":[{\"advisoryKey\":{\"id\":\"GHSA-guarded-fixture\"},\"aliases\":[\"CVE-2026-99998\"],\"title\":\"Withdrawn fixture\"}]}"));
        TenantContext.runAsPlatform(()->advisoryStaging.stage(guarded,"test"));platform.withdraw(guarded,"test");
        var rejected=assertThrows(org.springframework.web.server.ResponseStatusException.class,()->TenantContext.runAsPlatform(()->{com.prototype.vulnwatch.support.ReviewedIntelligenceTestSupport.publishAll(context);return null;}));
        assertTrue(Objects.toString(rejected.getReason(),"").contains("PACKAGE_EVIDENCE_CHANGED"));
    }
    @Test void publicationDeliveryAssessesMappedComponentsAndWithdrawalRetainsHistory() throws Exception {
        var tenant=tenants.getDefaultTenant();UUID component=component(tenant,"delivery-fixture","1");
        var prior=service.policy(tenant);service.policy(tenant,new TenantPackageIntelligenceService.Policy(true,List.of("pkg:npm/delivery-fixture@"),prior.revision()),"test");
        platform.settings(true,false,"test");service.component(tenant,component,true);
        UUID packageId=platform.demand(new PackageCoordinate("NPM","delivery-fixture","1"));
        for(int i=0;i<30;i++) {
            var item=platform.claim();if(item==null) break;
            platform.publish(item,mapper.readTree("{\"version\":{\"licenses\":[\"MIT\"]}}"));
            if(item.packageId().equals(packageId)) break;
        }
        UUID snapshot=platform.read(packageId).snapshotId();assertNotNull(snapshot);
        for(int i=0;i<30;i++) service.consumePublication(tenant);
        assertEquals(snapshot,service.component(tenant,component,false).assessedSnapshotId());
        platform.withdraw(packageId,"test");platform.settings(false,false,"test");
        for(int i=0;i<30;i++) service.consumePublication(tenant);
        assertNull(service.component(tenant,component,false).snapshotId());
        work.runScoped(tenant,()->{
            assertEquals(0,jdbc.queryForObject("select count(*) from package_assessments where tenant_id=? and component_id=?",Integer.class,tenant.getId(),component));
            assertEquals(1,jdbc.queryForObject("select count(*) from package_assessment_history where tenant_id=? and component_id=?",Integer.class,tenant.getId(),component));
        });
    }
    @Test
    void nonPlatformApiKeyCannotOperateThePlatformProvider() throws Exception {
        http.perform(get("/api/platform/package-intelligence").header("X-API-Key","test-api-key")).andExpect(status().isForbidden());
        http.perform(put("/api/platform/package-intelligence/settings").header("X-API-Key","test-api-key").contentType("application/json").content("{\"enabled\":true,\"graphEnabled\":true}")).andExpect(status().isForbidden());
    }
    @Test void routesRequireAuthenticationAndTenantContextAndRejectForeignSubjects() throws Exception {
        var tenant=tenants.getDefaultTenant();UUID missing=UUID.randomUUID();
        http.perform(get("/api/package-intelligence/components/"+missing)).andExpect(status().isUnauthorized());
        http.perform(get("/api/package-intelligence/components/"+missing).header("X-API-Key","test-api-key")).andExpect(status().isForbidden());
        http.perform(get("/api/package-intelligence/components/"+missing).header("X-API-Key","test-api-key").header("X-Tenant-ID",tenant.getId().toString())).andExpect(status().isNotFound());
        http.perform(post("/api/package-intelligence/components/"+missing+"/refresh").header("X-API-Key","test-api-key").header("X-Tenant-ID",tenant.getId().toString())).andExpect(status().isNotFound());
    }
}
