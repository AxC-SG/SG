package com.prototype.vulnwatch.packageintel;

import java.sql.DriverManager;
import java.util.ArrayList;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.datasource.init.ScriptUtils;

/** One-shot owner bootstrap; does not start an API, run feeds, or delete inventory. */
public final class PackageIntelligenceSchemaTool {
    private static final org.slf4j.Logger LOG=org.slf4j.LoggerFactory.getLogger(PackageIntelligenceSchemaTool.class);
    private PackageIntelligenceSchemaTool() { }
    public static void main(String[] args) throws Exception {
        if(args.length!=1 || !args[0].equals("install")) throw new IllegalArgumentException("Usage: PackageIntelligenceSchemaTool install");
        String url=System.getenv("DB_URL"),user=System.getenv("DB_USERNAME");
        if(url==null || user==null) throw new IllegalArgumentException("DB_URL and DB_USERNAME must be supplied to the schema-owner process");
        try(var connection=DriverManager.getConnection(url,user,System.getenv().getOrDefault("DB_PASSWORD",""))) {
            connection.setAutoCommit(false);
            try {
                ScriptUtils.executeSqlScript(connection,new ClassPathResource("db/package-intelligence/platform.sql"));
                var schemas=new ArrayList<String>();
                try(var statement=connection.createStatement();var rows=statement.executeQuery("select distinct t.schema_name from platform.tenants t join pg_namespace n on n.nspname=t.schema_name")) {
                    while(rows.next()) schemas.add(rows.getString(1));
                }
                for(String schema:schemas) PackageIntelligenceSchema.installTenant(connection,schema);
                connection.commit();LOG.info("PACKAGE_INTELLIGENCE_SCHEMA_READY tenants={} provider_default=disabled",schemas.size());
            } catch(Exception e) {connection.rollback();throw e;}
        }
    }
}
