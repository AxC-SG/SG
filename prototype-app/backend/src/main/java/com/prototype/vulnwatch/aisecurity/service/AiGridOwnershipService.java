package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.domain.Tenant;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/** Resolves explicit owner states without promoting provider tags to authoritative ownership. */
@Service
public class AiGridOwnershipService {
    private final NamedParameterJdbcTemplate jdbc;

    public AiGridOwnershipService(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Ownership lives in the canonical model; only the coverage gap follows the artifact's effective status. */
    public void resolveRun(Tenant tenant, UUID runId) {
        reconcileGaps(tenant, runId);
    }

    /** Canonical: an artifact has a gap while its effective status is anything but OWNED. */
    private void reconcileGaps(Tenant tenant, UUID runId) {
        List<Map.Entry<UUID, String>> observed = jdbc.query("""
                select a.id, coalesce(e.ownership_status, 'UNOWNED') as status
                  from ai_security_artifacts a
                  join ai_security_artifact_sources s on s.artifact_id = a.id and s.run_id = :runId
                  left join ownership_effective_assignment e on e.subject_id = a.ownership_subject_id
                 where a.active = true
                 group by a.id, e.ownership_status
                """, Map.of("runId", runId), (rs, n) -> Map.entry(rs.getObject(1, UUID.class), rs.getString(2)));
        for (Map.Entry<UUID, String> artifact : observed) {
            if ("OWNED".equals(artifact.getValue())) {
                resolveGap(tenant, artifact.getKey());
            } else {
                upsertGap(tenant, runId, artifact.getKey(), artifact.getValue(), "The effective ownership status is " + artifact.getValue());
            }
        }
    }

    private void upsertGap(Tenant tenant, UUID runId, UUID artifactId, String ownerState, String reason) {
        String fingerprint = sha256(tenant.getId() + "|" + artifactId + "|UNRESOLVED_OWNER");
        jdbc.update("""
                insert into ai_grid_coverage_gaps (id, tenant_id, fingerprint, run_id, artifact_id,
                    state, reason, required_action)
                values (:id, :tenantId, :fingerprint, :runId, :artifactId, 'UNRESOLVED_OWNER', :reason,
                    'Confirm an accountable owner or add an approved ownership mapping')
                on conflict (tenant_id, fingerprint) do update set run_id = excluded.run_id,
                    reason = excluded.reason, status = 'OPEN', last_observed_at = now(), resolved_at = null
                """, new MapSqlParameterSource().addValue("id", UUID.randomUUID()).addValue("tenantId", tenant.getId())
                .addValue("fingerprint", fingerprint).addValue("runId", runId).addValue("artifactId", artifactId)
                .addValue("reason", ownerState + ": " + reason));
    }

    private void resolveGap(Tenant tenant, UUID artifactId) {
        jdbc.update("""
                update ai_grid_coverage_gaps set status = 'RESOLVED', resolved_at = now(), last_observed_at = now()
                 where tenant_id = :tenantId and artifact_id = :artifactId
                   and state = 'UNRESOLVED_OWNER' and status = 'OPEN'
                """, Map.of("tenantId", tenant.getId(), "artifactId", artifactId));
    }

    private String sha256(String value) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8))); }
        catch (Exception e) { throw new IllegalStateException("Unable to fingerprint ownership gap", e); }
    }
}
