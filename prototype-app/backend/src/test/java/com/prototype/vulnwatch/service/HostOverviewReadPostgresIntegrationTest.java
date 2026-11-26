package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class HostOverviewReadPostgresIntegrationTest {
    @Test
    void aggregatesWithoutMultiplyingFindingsAndExcludesOtherTenants() {
        var db = LocalPostgresTestDatabase.provision("host_overview_signals");
        var ds = new DriverManagerDataSource(db.url(), db.username(), db.password());
        var jdbc = new JdbcTemplate(ds);
        jdbc.execute("create table assets(id uuid,tenant_id uuid,type text)");
        jdbc.execute("create table cis(id uuid,tenant_id uuid,asset_id uuid)");
        jdbc.execute("create table software_instances(ci_id uuid,display_name text,publisher text,normalized_product text,normalized_publisher text)");
        jdbc.execute("create table findings(tenant_id uuid,asset_id uuid,status text)");
        UUID tenantId = UUID.randomUUID(), other = UUID.randomUUID(), host = UUID.randomUUID(), empty = UUID.randomUUID(), ci = UUID.randomUUID();
        jdbc.update("insert into assets values (?,?,'HOST'),(?,?,'HOST'),(?,?,'HOST'),(?,?,'APPLICATION')",
                host, tenantId, empty, tenantId, UUID.randomUUID(), other, UUID.randomUUID(), tenantId);
        jdbc.update("insert into cis values (?,?,?)", ci, tenantId, host);
        jdbc.update("insert into software_instances values (?,'Windows Server 2022','Microsoft',null,null),(?,'Other software',null,null,null)", ci, ci);
        jdbc.update("insert into findings values (?,?,'OPEN'),(?,?,'RESOLVED')", tenantId, host, tenantId, host);
        var tenant = new Tenant(); tenant.setId(tenantId);
        var scope = mock(TenantSchemaExecutionService.class);
        when(scope.run(eq(tenant), org.mockito.ArgumentMatchers.<Supplier<List<HostOverviewReadService.Signal>>>any()))
                .thenAnswer(call -> call.<Supplier<List<HostOverviewReadService.Signal>>>getArgument(1).get());
        var result = new HostOverviewReadService(new NamedParameterJdbcTemplate(ds), scope).list(tenant);
        assertEquals(2, result.size());
        var populated = result.stream().filter(row -> row.assetId().equals(host)).findFirst().orElseThrow();
        assertEquals("Windows Server", populated.operatingSystem());
        assertEquals(1, populated.openFindingCount());
        var unknown = result.stream().filter(row -> row.assetId().equals(empty)).findFirst().orElseThrow();
        assertEquals("Unknown", unknown.operatingSystem());
        assertEquals(0, unknown.openFindingCount());
    }
}
