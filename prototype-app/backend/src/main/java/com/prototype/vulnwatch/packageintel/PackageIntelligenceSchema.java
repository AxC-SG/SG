package com.prototype.vulnwatch.packageintel;

import com.prototype.vulnwatch.service.TenantSchemaService;
import com.prototype.vulnwatch.service.TenantService;
import java.sql.Connection;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import org.springframework.stereotype.Component;

/** Explicit schema-owner bootstrap. Disabled on normal API/worker nodes. No request-path DDL. */
@Component
@ConditionalOnProperty(name="app.package-intelligence.bootstrap",havingValue="true")
public class PackageIntelligenceSchema implements ApplicationRunner {
    private final JdbcTemplate jdbc;
    private final TenantService tenants;
    private final TenantSchemaService schemas;
    public PackageIntelligenceSchema(@Qualifier("platformJdbcTemplate") JdbcTemplate jdbc,TenantService tenants,TenantSchemaService schemas){this.jdbc=jdbc;this.tenants=tenants;this.schemas=schemas;}
    public static void installTenant(Connection connection,String schema) throws java.sql.SQLException {
        if(schema==null || !schema.matches("[a-z_][a-z0-9_]{0,119}")) throw new IllegalArgumentException("Invalid tenant schema");
        try(var statement=connection.createStatement()) {
            statement.execute("set local search_path to \""+schema+"\",platform,public");
            ScriptUtils.executeSqlScript(connection,new ClassPathResource("db/package-intelligence/tenant.sql"));
        }
    }
    public void run(ApplicationArguments args) throws Exception {
        try(Connection connection=jdbc.getDataSource().getConnection()) {
            connection.setAutoCommit(false);
            try {
                ScriptUtils.executeSqlScript(connection,new ClassPathResource("db/package-intelligence/platform.sql"));
                for(var tenant:tenants.listActiveTenants()) {
                    String schema=schemas.normalizeSchemaName(tenant.getSchemaName());
                    installTenant(connection,schema);
                }
                connection.commit();
            } catch(Exception e){connection.rollback();throw e;}
        }
    }
}
