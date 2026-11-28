package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;

/** Compact overview signals, without loading each host's software and findings graph. */
@Service
public class HostOverviewReadService {
    public record Signal(UUID assetId, String operatingSystem, long openFindingCount) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final TenantSchemaExecutionService scope;

    public HostOverviewReadService(NamedParameterJdbcTemplate jdbc, TenantSchemaExecutionService scope) {
        this.jdbc = jdbc;
        this.scope = scope;
    }

    public List<Signal> list(Tenant tenant) {
        // The operating system comes from the first package, by name, with a field that names one. Fields are matched
        // one at a time so words from neighbouring fields cannot combine.
        return scope.run(tenant, () -> jdbc.query("""
                with operating_system_matches as (
                  select c.asset_id,s.display_name,s.id,field.position,case
                    when field.value like '%windows server%' then 'Windows Server'
                    when field.value like '%windows%' then 'Windows'
                    when field.value like '%ubuntu%' then 'Ubuntu'
                    when field.value like '%debian%' then 'Debian'
                    when field.value like '%amazon linux%' then 'Amazon Linux'
                    when field.value like '%red hat%' or field.value like '%rhel%' then 'RHEL'
                    when field.value like '%centos%' then 'CentOS'
                    when field.value like '%rocky%' then 'Rocky Linux'
                    when field.value like '%suse%' then 'SUSE Linux'
                    when field.value like '%mac os%' or field.value like '%macos%' or field.value like '%os x%' then 'macOS'
                    when field.value like '%linux%' then 'Linux'
                  end as label
                  from cis c join software_instances s on s.ci_id=c.id
                  cross join lateral (values (1,lower(s.display_name)),(2,lower(s.publisher)),
                    (3,lower(s.normalized_product)),(4,lower(s.normalized_publisher))) as field(position,value)
                  where c.tenant_id=:tenantId
                ), operating_systems as (
                  select distinct on (asset_id) asset_id,label from operating_system_matches
                  where label is not null order by asset_id,display_name,id,position
                ), finding_counts as (
                  select asset_id,count(*) as total from findings
                  where tenant_id=:tenantId and status<>'RESOLVED' group by asset_id
                )
                select a.id,coalesce(o.label,'Unknown') as operating_system,
                  coalesce(f.total,0) as open_finding_count
                from assets a left join operating_systems o on o.asset_id=a.id
                  left join finding_counts f on f.asset_id=a.id
                where a.tenant_id=:tenantId and a.type='HOST'
                order by a.id
                """, Map.of("tenantId", tenant.getId()), (rs, row) -> new Signal(
                rs.getObject("id", UUID.class), rs.getString("operating_system"), rs.getLong("open_finding_count"))));
    }
}
