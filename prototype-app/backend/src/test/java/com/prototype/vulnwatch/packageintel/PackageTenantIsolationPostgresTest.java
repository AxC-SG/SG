package com.prototype.vulnwatch.packageintel;

import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named="run.postgres.it",matches="true")
class PackageTenantIsolationPostgresTest {
    @Test void restrictedRoleCannotReadOrWritePeerPoliciesMappingsOrAssessments() throws Exception {
        var db=LocalPostgresTestDatabase.provision("package_tenant_isolation");
        var ds=new DriverManagerDataSource(db.url(),db.username(),db.password());
        String role="package_test_"+UUID.randomUUID().toString().replace("-","");
        try(var c=ds.getConnection();var sql=c.createStatement()) {
            sql.execute("create schema platform");sql.execute("create schema tenant_one");
            ScriptUtils.executeSqlScript(c,new ClassPathResource("db/package-intelligence/platform.sql"));
            sql.execute("set search_path to tenant_one,platform,public");
            ScriptUtils.executeSqlScript(c,new ClassPathResource("db/package-intelligence/tenant.sql"));
            UUID first=UUID.randomUUID(),peer=UUID.randomUUID(),packageId=UUID.randomUUID();
            sql.execute("insert into platform.package_identities values('"+packageId+"','NPM','example','1')");
            for(UUID tenant:new UUID[]{first,peer}) {
                sql.execute("insert into package_lookup_policies(tenant_id) values('"+tenant+"')");
                sql.execute("insert into component_package_mappings(tenant_id,component_id,package_id,original_purl,policy_revision) values('"+tenant+"','"+UUID.randomUUID()+"','"+packageId+"','pkg:npm/example@1',1)");
                sql.execute("insert into package_assessments(tenant_id,component_id,policy_revision,evaluator_version,evidence) values('"+tenant+"','"+UUID.randomUUID()+"',1,'v1','{}')");
            }
            sql.execute("create role "+role+" nologin");
            sql.execute("grant usage on schema tenant_one,platform to "+role);
            sql.execute("grant select,insert,update,delete on all tables in schema tenant_one to "+role);
            sql.execute("set role "+role);sql.execute("set app.current_tenant_id='"+first+"'");
            for(String table:new String[]{"package_lookup_policies","component_package_mappings","package_assessments"}) {
                try(var rows=sql.executeQuery("select count(*) from "+table)){rows.next();assertEquals(1,rows.getInt(1),table);}
                assertEquals(0,sql.executeUpdate("delete from "+table+" where tenant_id='"+peer+"'"),table);
            }
            assertThrows(java.sql.SQLException.class,()->sql.execute("insert into package_lookup_policies(tenant_id) values('"+UUID.randomUUID()+"')"));
            sql.execute("reset role");sql.execute("drop owned by "+role);sql.execute("drop role "+role);
        } finally {
            try(var c=ds.getConnection();var sql=c.createStatement()){sql.execute("reset role");sql.execute("drop owned by "+role);sql.execute("drop role if exists "+role);}catch(java.sql.SQLException ignored) { }
        }
    }
}
