package com.prototype.vulnwatch.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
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

    /** The latest investigation of the CVE that is not CLOSED, or null; evidence is only written against one. */
    public Long latestOpenInvestigationId(String cveId) {
        return jdbc.query("""
                SELECT i.id FROM investigations i JOIN vulnerabilities v ON v.id = i.vulnerability_id
                 WHERE v.external_id = ? AND i.status <> 'CLOSED' ORDER BY i.updated_at DESC, i.id DESC LIMIT 1""",
                rs -> rs.next() ? rs.getLong(1) : null, cveId);
    }

    /**
     * Records an org-wide CVE suppress as one {@code EXCEPTION} row when the CVE has an open investigation; otherwise
     * nothing is written and the suppress keeps only its audit event. The row covers every SUPPRESSED finding of the
     * vulnerability, has no team, and its hash covers the CVE, reason code, duration and finding IDs, never the
     * justification (MVP §10.2).
     */
    @Transactional
    public Optional<UUID> recordOrgCveSuppression(String cveId, UUID vulnerabilityId, String reasonCode, Integer durationDays, String actor) {
        Long investigationId = latestOpenInvestigationId(cveId);
        if (investigationId == null) return Optional.empty();
        List<String> findingIds = jdbc.queryForList(
                "SELECT id::text FROM findings WHERE vulnerability_id = ? AND status = 'SUPPRESSED' ORDER BY id::text", String.class, vulnerabilityId);
        String payload = String.join("|", "ORG_CVE_SUPPRESS", cveId, reasonCode == null ? "" : reasonCode.trim(),
                durationDays == null ? "" : durationDays.toString(), String.join(",", findingIds));
        return Optional.of(record("EXCEPTION", investigationId, cveId, null, List.of(), findingIds.size(), sha256(payload), actor));
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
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
