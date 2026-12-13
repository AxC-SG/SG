package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.util.*;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** Database projection benchmark, not a claim of end-to-end API or provider throughput. */
@EnabledIfSystemProperty(named="run.package.scale",matches="true")
class PackageScalePostgresTest {
    @Test void bulkCoverageProjectionRemainsBoundedAtThePlannedCorpusSize() throws Exception {
        var db=LocalPostgresTestDatabase.provision("package_scale");var ds=new DriverManagerDataSource(db.url(),db.username(),db.password());
        var platformJdbc=new JdbcTemplate(ds);var mapper=new ObjectMapper();
        try(var c=ds.getConnection();var sql=c.createStatement()) {
            sql.execute("create schema platform");sql.execute("create schema tenant_scale");
            ScriptUtils.executeSqlScript(c,new ClassPathResource("db/package-intelligence/platform.sql"));
            sql.execute("set search_path to tenant_scale,platform,public");
            ScriptUtils.executeSqlScript(c,new ClassPathResource("db/package-intelligence/tenant.sql"));
            sql.execute("create table inventory_components(id uuid primary key,tenant_id uuid not null,purl text,license text,component_status text)");
            sql.execute("create index inventory_package_tenant on inventory_components(tenant_id,id)");
            sql.execute("insert into platform.package_identities select md5('pkg:'||g)::uuid,'NPM','fixture-'||(g%200),(g/200)::text from generate_series(0,99999) g");
            sql.execute("insert into platform.package_evidence_snapshots select id,id,md5(id::text),'{\"warnings\":[],\"version\":{\"licenses\":[\"MIT\"]}}'::jsonb,now() from platform.package_identities");
            sql.execute("insert into platform.package_publications(package_id,snapshot_id,published_at,checked_at) select id,id,now(),now() from platform.package_identities");
            sql.execute("insert into package_lookup_policies(tenant_id,enabled,public_purl_prefixes) select md5('tenant:'||g)::uuid,true,(select jsonb_agg('pkg:npm/fixture-'||p||'@') from generate_series(0,199) p) from generate_series(0,99) g");
            sql.execute("insert into inventory_components select md5('component:'||g)::uuid,md5('tenant:'||(g%100))::uuid,'pkg:npm/fixture-'||(g%200)||'@'||((g%100000)/200),'MIT','ACTIVE' from generate_series(0,999999) g");
            sql.execute("insert into component_package_mappings(tenant_id,component_id,package_id,original_purl,policy_revision) select tenant_id,id,md5('pkg:'||(g%100000))::uuid,purl,1 from inventory_components join generate_series(0,999999) g on id=md5('component:'||g)::uuid");
            sql.execute("analyze inventory_components");sql.execute("analyze component_package_mappings");
        }
        try(var connection=ds.getConnection()) {
            connection.createStatement().execute("set search_path to tenant_scale,platform,public");
            var jdbc=new JdbcTemplate(new SingleConnectionDataSource(connection,true));
            UUID tenantId=jdbc.queryForObject("select md5('tenant:0')::uuid",UUID.class);
            try(var statement=connection.createStatement()){statement.execute("set app.current_tenant_id='"+tenantId+"'");}
            var tenant=new Tenant();tenant.setId(tenantId);
            var schemas=mock(TenantSchemaExecutionService.class);
            when(schemas.run(any(Tenant.class),org.mockito.ArgumentMatchers.<Supplier<Object>>any())).thenAnswer(invocation->((Supplier<?>)invocation.getArgument(1)).get());
            var service=new TenantPackageIntelligenceService(jdbc,schemas,new PackagePlatformStore(platformJdbc,mapper),mapper);
            List<UUID> ids=jdbc.queryForList("select id from inventory_components where tenant_id=? order by id limit 200",UUID.class,tenantId);
            List<Long> elapsed=new ArrayList<>();
            for(int iteration=0;iteration<25;iteration++) {
                long start=System.nanoTime();var rows=service.statuses(tenant,ids);long ms=(System.nanoTime()-start)/1_000_000;
                assertEquals(200,rows.size());assertTrue(rows.stream().allMatch(row->row.state().equals("ENRICHED")));
                if(iteration>=5) elapsed.add(ms);
            }
            Collections.sort(elapsed);long p95=elapsed.get((int)Math.ceil(elapsed.size()*0.95)-1);
            System.out.println("PACKAGE_PROJECTION packages=100000 mappings=1000000 tenants=100 page=200 measured=20 p95_ms="+p95);
            assertTrue(p95<500,"Stored bulk coverage p95 exceeded the 500 ms target: "+p95);
        }
    }
}
