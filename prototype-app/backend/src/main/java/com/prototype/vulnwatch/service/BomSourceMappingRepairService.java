package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Repair source pointers using full package identities, retaining every source and inventory row. */
@Service
public class BomSourceMappingRepairService {
    private final JdbcTemplate jdbc;
    private final BomContributionService contributions;
    public BomSourceMappingRepairService(JdbcTemplate jdbc,BomContributionService contributions) { this.jdbc=jdbc;this.contributions=contributions; }

    // Caller owns the enqueue transaction and document lock. No names-only or cross-asset matching.
    public int repairExactMappings(Tenant tenant,UUID bomId) {
        var repaired=jdbc.queryForList("""
            with exact_matches as (
                select b.tenant_id,b.source_id,b.id as bom_id,c.id as component_id,i.id as inventory_id,
                    lower(trim(i.purl)) as identity_key,count(*) over(partition by i.id) as matches
                from bom_ingestion_records b
                join bom_sources s on s.id=b.source_id and s.tenant_id=b.tenant_id and s.asset_id=b.asset_id and s.current_bom_id=b.id
                join bom_components c on c.bom_id=b.id and c.tenant_id=b.tenant_id and c.is_active=true
                join inventory_components i on i.tenant_id=b.tenant_id and i.asset_id=b.asset_id
                    and i.component_status='ACTIVE' and i.purl=c.purl
                where b.tenant_id=? and b.id=? and b.status='ACTIVE'
                    and c.purl is not null and length(trim(c.purl)) between 1 and 700 and %s
            )
            insert into bom_component_contributions as existing
                (id,tenant_id,source_id,bom_id,bom_component_id,inventory_component_id,resolved_identity_key,
                 contribution_state,authoritative_absence,first_contributed_at,last_contributed_at)
            select gen_random_uuid(),tenant_id,source_id,bom_id,component_id,inventory_id,identity_key,
                'SUPPORTED',false,clock_timestamp(),clock_timestamp() from exact_matches where matches=1
            on conflict (tenant_id,source_id,inventory_component_id) do update
                set bom_component_id=excluded.bom_component_id,last_contributed_at=excluded.last_contributed_at
                where existing.contribution_state='SUPPORTED' and existing.bom_id=excluded.bom_id
                    and existing.bom_component_id is distinct from excluded.bom_component_id
            returning inventory_component_id
            """.formatted(BomComponentCategorizationService.softwareTypeSql("c")),UUID.class,tenant.getId(),bomId);
        if(!repaired.isEmpty()) {
            UUID assetId=jdbc.queryForObject("select asset_id from bom_ingestion_records where tenant_id=? and id=?",UUID.class,tenant.getId(),bomId);
            contributions.recomputeEvidenceStates(assetId,new java.util.LinkedHashSet<>(repaired),java.time.Instant.now());
        }
        return repaired.size();
    }
}
