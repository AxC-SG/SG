package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.*;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties={"app.runtime.role=api","app.security.api-key=test-api-key","app.correlation.backfill-targets-on-startup=false"})
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named="run.postgres.it",matches="true")
class SoftwareIdentityFindingsPostgresIntegrationTest {
    static final LocalPostgresTestDatabase.DatabaseConfig DB=LocalPostgresTestDatabase.provision("software_identity_findings");
    @DynamicPropertySource static void database(DynamicPropertyRegistry r) {
        r.add("DB_URL",DB::url);r.add("DB_USERNAME",DB::username);r.add("DB_PASSWORD",DB::password);
    }
    @Autowired SoftwareIdentityFindingsService service;
    @Autowired TenantService tenants;
    @Autowired TenantSchemaExecutionService schemas;
    @Autowired SoftwareIdentityRepository identities;
    @Autowired InventoryComponentRepository components;
    @Autowired AssetRepository assets;
    @Autowired SbomUploadRepository uploads;
    @Autowired FindingRepository findings;
    @Autowired VulnerabilityRepository vulnerabilities;

    @Test void missingProductStillReturnsTheExactIdentitiesNineOpenFindingsAcrossPages() {
        Tenant tenant=tenants.getDefaultTenant();
        schemas.run(tenant,()->{
            var identity=identity();var component=component(tenant,identity,InventoryComponentStatus.ACTIVE);
            Set<UUID> expected=new HashSet<>();
            for(int i=0;i<9;i++) expected.add(finding(tenant,component,FindingStatus.OPEN).getId());
            finding(tenant,component,FindingStatus.RESOLVED);
            finding(tenant,component(tenant,identity,InventoryComponentStatus.RETIRED),FindingStatus.OPEN);
            // Same package spelling, but a different identity: it must never leak into this result.
            finding(tenant,component(tenant,identity(),InventoryComponentStatus.ACTIVE),FindingStatus.OPEN);
            assertNull(identity.getProduct());
            var first=service.list(tenant,identity.getId(),0,5);
            var second=service.list(tenant,identity.getId(),1,5);
            assertEquals(9,first.totalItems());assertEquals(2,first.totalPages());assertEquals(5,first.items().size());assertEquals(4,second.items().size());
            Set<UUID> actual=new HashSet<>();first.items().forEach(f->actual.add(f.id()));second.items().forEach(f->actual.add(f.id()));
            assertEquals(expected,actual);
            assertTrue(service.list(tenant,identity.getId(),2,5).items().isEmpty());
            Tenant other=new Tenant();other.setId(UUID.randomUUID());
            assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.list(other,identity.getId(),0,50));
        });
    }
    private SoftwareIdentity identity() {
        var s=new SoftwareIdentity();s.setCanonicalKey("npm:node-forge:"+UUID.randomUUID());s.setDisplayName("node-forge (npm)");return identities.save(s);
    }
    private InventoryComponent component(Tenant t,SoftwareIdentity s,InventoryComponentStatus status) {
        var a=new Asset();a.setTenant(t);a.setType(AssetType.APPLICATION);a.setName("Identity fixture");a.setIdentifier(UUID.randomUUID().toString());a=assets.save(a);
        var upload=new SbomUpload();upload.setTenant(t);upload.setAsset(a);upload.setFormat(SbomFormat.CYCLONEDX);upload.setOriginalFilename("identity-fixture.json");upload=uploads.save(upload);
        var c=new InventoryComponent();c.setTenant(t);c.setAsset(a);c.setSbomUpload(upload);c.setPackageName("node-forge");c.setVersion("1.4.0");c.setEcosystem("npm");c.setPurl("pkg:npm/node-forge@1.4.0");c.setSoftwareIdentity(s);c.setComponentStatus(status);return components.save(c);
    }
    private Finding finding(Tenant t,InventoryComponent c,FindingStatus status) {
        var v=new Vulnerability();v.setExternalId("CVE-2099-"+UUID.randomUUID().toString().substring(0,8));v.setTitle("Identity fixture");v.setSource(VulnerabilitySource.NVD);v.setSeverity("HIGH");v.setCvssScore(8.1);v.setLastModifiedAt(Instant.now());v=vulnerabilities.save(v);
        var f=new Finding();f.setTenant(t);f.setAsset(c.getAsset());f.setComponent(c);f.setVulnerability(v);f.setStatus(status);f.setRiskScore(8.1);f.setMatchedBy("identity-regression");return findings.save(f);
    }
}
