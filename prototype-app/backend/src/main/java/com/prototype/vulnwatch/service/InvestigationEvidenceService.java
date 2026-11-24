package com.prototype.vulnwatch.service;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The only writer of {@code investigation_action_evidence} (phase-0C §4.3). A row records what an investigation action
 * covered: team ID, assignment IDs, a finding count and a payload hash. It never holds a channel or recipient address,
 * justification or other free text (MVP §10.2). The table is append-only (trigger), so rows are never updated.
 */
@Service
public class InvestigationEvidenceService {

    static final Set<String> ACTION_TYPES = Set.of("NOTIFY_EXPORT", "CAMPAIGN_LAUNCH", "TICKET_BATCH", "EXCEPTION");

    private final JdbcTemplate jdbc;

    public InvestigationEvidenceService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * Appends one evidence row in the current tenant and returns its ID. {@code investigationId} is the investigation's
     * numeric key ({@code investigations.id} is bigint; the phase-0C sketch says UUID).
     */
    @Transactional
    public UUID record(String actionType, Long investigationId, String cveId, UUID teamId, List<UUID> assignmentIds,
                       int findingCount, String payloadHash, String actor) {
        if (!ACTION_TYPES.contains(actionType)) throw new IllegalArgumentException("Unknown evidence action type " + actionType);
        if (investigationId == null || cveId == null || payloadHash == null || actor == null) {
            throw new IllegalArgumentException("Evidence needs an investigation, CVE, payload hash and actor");
        }
        UUID id = UUID.randomUUID();
        UUID[] assignments = (assignmentIds == null ? List.<UUID>of() : assignmentIds).toArray(UUID[]::new);
        jdbc.update(con -> {
            var ps = con.prepareStatement("""
                    INSERT INTO investigation_action_evidence (tenant_id, id, investigation_id, cve_external_id, action_type, team_id,
                        assignment_ids, finding_count, payload_hash, actor)
                    VALUES (NULLIF(current_setting('app.current_tenant_id', true), '')::uuid, ?, ?, ?, ?, ?, ?, ?, ?, ?)""");
            ps.setObject(1, id);
            ps.setLong(2, investigationId);
            ps.setString(3, cveId);
            ps.setString(4, actionType);
            ps.setObject(5, teamId);
            ps.setArray(6, con.createArrayOf("uuid", assignments));
            ps.setInt(7, findingCount);
            ps.setString(8, payloadHash);
            ps.setString(9, actor);
            return ps;
        });
        return id;
    }
}
