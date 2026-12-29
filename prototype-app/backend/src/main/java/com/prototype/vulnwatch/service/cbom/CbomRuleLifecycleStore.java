package com.prototype.vulnwatch.service.cbom;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * The tenant's rule lock and its history of rule changes and package updates. Callers must already be inside
 * the tenant's schema context and transaction; table names resolve through the tenant search path.
 */
@Component
public class CbomRuleLifecycleStore {

    public record HistoryEntry(UUID id, String packageId, String action, String fromVersion, String toVersion,
            String actor, String reason, String impactJson, Instant createdAt) { }

    private final JdbcTemplate jdbc;

    public CbomRuleLifecycleStore(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    /** Held by an evaluation until it commits, so a rule switch waits for it and then checks what it wrote. */
    public void lockRulesForEvaluation(UUID tenantId) {
        jdbc.queryForList("select pg_advisory_xact_lock_shared(hashtextextended('cbom-rules:' || ?, 0))", tenantId.toString());
    }

    /** Held by a change to the tenant's rule configuration; evaluations that start later read the new one. */
    public void lockRulesForChange(UUID tenantId) {
        jdbc.queryForList("select pg_advisory_xact_lock(hashtextextended('cbom-rules:' || ?, 0))", tenantId.toString());
    }

    public void recordHistory(UUID tenantId, String packageId, String action, String fromVersion, String toVersion,
            String actor, String reason, String parametersJson, String impactJson) {
        jdbc.update("""
                INSERT INTO cbom_rule_selection_history
                    (id, tenant_id, package_id, action, from_version, to_version, actor, reason, parameters_json, impact_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, cast(? as jsonb), cast(? as jsonb))
                """, UUID.randomUUID(), tenantId, packageId, action, fromVersion, toVersion, actor, reason,
                parametersJson == null ? "{}" : parametersJson, impactJson);
    }

    public List<HistoryEntry> history(UUID tenantId, int limit) {
        return jdbc.query("""
                SELECT id, package_id, action, from_version, to_version, actor, reason,
                       impact_json::text, created_at
                  FROM cbom_rule_selection_history WHERE tenant_id = ? ORDER BY created_at DESC, id LIMIT ?
                """, (rs, row) -> new HistoryEntry(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                        rs.getString(4), rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8),
                        rs.getTimestamp(9).toInstant()), tenantId, Math.max(1, Math.min(200, limit)));
    }
}
