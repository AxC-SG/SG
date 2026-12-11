package com.prototype.vulnwatch.service.assetidentity;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.OrgCveRecordService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Keeps the CVE records' affected-asset counts in step with the linking layer (asset dedup Phase 4, ASSET_COUNTS):
 * when links change or the reader is switched, the tenant's applicable vulnerabilities are re-projected. Call it
 * outside any transaction; it sets the tenant context before opening its own.
 */
@Component
public class CanonicalCountRefresher {

    private final JdbcTemplate jdbc;
    private final TenantWorkRunner runner;
    private final OrgCveRecordService orgCveRecords;

    public CanonicalCountRefresher(JdbcTemplate jdbc, TenantWorkRunner runner, OrgCveRecordService orgCveRecords) {
        this.jdbc = jdbc;
        this.runner = runner;
        this.orgCveRecords = orgCveRecords;
    }

    /** Re-projects every vulnerability that applies to the tenant's inventory. Returns the records updated. */
    public int refresh(Tenant tenant) {
        List<UUID> vulnerabilityIds = runner.runScoped(tenant, () -> jdbc.queryForList("""
                SELECT DISTINCT s.vulnerability_id
                  FROM component_vulnerability_states s
                  JOIN inventory_components c ON c.id = s.component_id
                 WHERE s.applicability_state = 'APPLICABLE' AND c.component_status = 'ACTIVE'
                """, UUID.class));
        return vulnerabilityIds.isEmpty() ? 0 : orgCveRecords.refreshForTenantAndVulnerabilities(tenant, vulnerabilityIds);
    }
}
