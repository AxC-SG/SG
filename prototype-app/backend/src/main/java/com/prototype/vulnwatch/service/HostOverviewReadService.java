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
        return scope.run(tenant, () -> jdbc.query("""
                with host_software as (
                  select c.asset_id,
                    lower(concat_ws(' ',s.display_name,s.publisher,s.normalized_product,s.normalized_publisher)) as label
                  from cis c join software_instances s on s.ci_id=c.id
                  where c.tenant_id=:tenantId
                ), operating_systems as (
                  select asset_id,min(case
                    when label like '%windows server%' then '01Windows Server'
                    when label like '%windows%' then '02Windows'
                    when label like '%ubuntu%' then '03Ubuntu'
                    when label like '%debian%' then '04Debian'
                    when label like '%amazon linux%' then '05Amazon Linux'
                    when label like '%red hat%' or label like '%rhel%' then '06RHEL'
                    when label like '%centos%' then '07CentOS'
                    when label like '%rocky%' then '08Rocky Linux'
                    when label like '%suse%' then '09SUSE Linux'
                    when label like '%mac os%' or label like '%macos%' or label like '%os x%' then '10macOS'
                    when label like '%linux%' then '11Linux'
                  end) as label
                  from host_software group by asset_id
                ), finding_counts as (
                  select asset_id,count(*) as total from findings
                  where tenant_id=:tenantId and status<>'RESOLVED' group by asset_id
                )
                select a.id,coalesce(substring(o.label from 3),'Unknown') as operating_system,
                  coalesce(f.total,0) as open_finding_count
                from assets a left join operating_systems o on o.asset_id=a.id
                  left join finding_counts f on f.asset_id=a.id
                where a.tenant_id=:tenantId and a.type='HOST'
                order by a.id
                """, Map.of("tenantId", tenant.getId()), (rs, row) -> new Signal(
                rs.getObject("id", UUID.class), rs.getString("operating_system"), rs.getLong("open_finding_count"))));
    }
}
