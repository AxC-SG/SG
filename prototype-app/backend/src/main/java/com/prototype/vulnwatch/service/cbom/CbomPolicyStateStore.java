package com.prototype.vulnwatch.service.cbom;

import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * What a tenant's CBOMs were last checked with ({@code cbom_policy_state}), and the claim that lets one worker at a time
 * refresh the tenant. Callers must already be inside the tenant's schema context and transaction.
 */
@Component
public class CbomPolicyStateStore {
    private static final int CLAIM_MINUTES = 10;

    public record State(String packageVersion, String packageDigest, String pausedRules, String profileVersions,
                        int libraryVersion) { }

    private final JdbcTemplate jdbc;

    public CbomPolicyStateStore(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    public Optional<State> find(UUID tenantId) {
        return jdbc.query("select package_version, package_digest, paused_rules, profile_versions, library_version from cbom_policy_state where tenant_id = ?",
                (rs, row) -> new State(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getInt(5)), tenantId).stream().findFirst();
    }

    /**
     * First record for a tenant, read from its assessments: an active CBOM last assessed with another package means the
     * tenant is still on that one; otherwise nothing needs refreshing. Profiles and libraries start at version 1, the
     * content every tenant had before versions were recorded.
     */
    public State seed(UUID tenantId, CbomRulePackageRegistry.RulePackage live, String firstProfileVersions) {
        jdbc.update("""
                insert into cbom_policy_state (tenant_id, package_version, package_digest, profile_versions)
                select ?, coalesce(older.rule_package_version, ?), coalesce(older.rule_package_digest, ?), ?
                  from (values (1)) one
                  left join (select last.rule_package_version, last.rule_package_digest
                               from bom_ingestion_records b
                               join lateral (select r.rule_package_version, r.rule_package_digest from cbom_assessment_runs r
                                              where r.tenant_id = b.tenant_id and r.bom_id = b.id and r.status = 'SUCCEEDED'
                                              order by r.created_at desc limit 1) last on true
                              where b.tenant_id = ? and b.bom_type = 'CBOM' and b.status = 'ACTIVE' and last.rule_package_digest <> ?
                              order by string_to_array(last.rule_package_version, '.')::int[] limit 1) older on true
                on conflict (tenant_id) do nothing
                """, tenantId, live.version(), live.digest(), firstProfileVersions, tenantId, live.digest());
        return find(tenantId).orElseThrow();
    }

    /** False when another worker is refreshing this tenant. A claim left by a worker that died expires. */
    public boolean claim(UUID tenantId) {
        return jdbc.update("""
                update cbom_policy_state set claimed_until = clock_timestamp() + make_interval(mins => ?)
                 where tenant_id = ? and (claimed_until is null or claimed_until < clock_timestamp())
                """, CLAIM_MINUTES, tenantId) == 1;
    }

    public void release(UUID tenantId) {
        jdbc.update("update cbom_policy_state set claimed_until = null where tenant_id = ?", tenantId);
    }

    public void saveVersions(UUID tenantId, CbomRulePackageRegistry.RulePackage live, String profileVersions, int libraryVersion) {
        jdbc.update("update cbom_policy_state set package_version = ?, package_digest = ?, profile_versions = ?, library_version = ?,"
                + " updated_at = now() where tenant_id = ?", live.version(), live.digest(), profileVersions, libraryVersion, tenantId);
    }

    public void savePausedRules(UUID tenantId, String pausedRules) {
        jdbc.update("update cbom_policy_state set paused_rules = ?, updated_at = now() where tenant_id = ?", pausedRules, tenantId);
    }
}
