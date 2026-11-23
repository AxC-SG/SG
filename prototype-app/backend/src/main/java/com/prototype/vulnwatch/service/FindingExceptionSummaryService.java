package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.dto.CampaignDtos.OwnerAtAdd;
import com.prototype.vulnwatch.dto.FindingExceptionSummaryResponse;
import com.prototype.vulnwatch.dto.FindingExceptionSummaryResponse.TeamRef;
import jakarta.persistence.EntityNotFoundException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Read model for the exception panel (Ownership Release 3, B7). The owner at request comes from the suppression request
 * that produced the exception; the owner at decision comes from the finding's latest SUPPRESSED event, which the
 * canonical writer snapshots for every suppression, requested or direct. Both are immutable once written, so a later
 * owner change never rewrites them. Reads only; the compensating control is returned here and nowhere it could reach
 * a log or audit payload.
 */
@Service
public class FindingExceptionSummaryService {
    private final JdbcTemplate jdbc;
    private final CampaignLedger ownerSnapshots;

    public FindingExceptionSummaryService(JdbcTemplate jdbc, CampaignLedger ownerSnapshots) {
        this.jdbc = jdbc;
        this.ownerSnapshots = ownerSnapshots;
    }

    private record FindingRow(String kind, String status, String type, String reason, String control, Instant until,
                              UUID ruleId, String ruleName) { }

    private record RequestRow(UUID id, String status, String requestedBy, Instant requestedAt, String type, String reason,
                              String control, Instant proposedUntil, UUID teamAtRequest, UUID appliedEventId) { }

    private record EventRow(UUID id, String actor, Instant at, UUID team) { }

    @Transactional(readOnly = true)
    public FindingExceptionSummaryResponse summary(UUID findingId) {
        FindingRow finding = jdbc.query("""
                SELECT finding_kind, status, exception_type, suppression_reason, compensating_control, suppressed_until,
                       suppressed_by_rule_id, suppressed_by_rule_name FROM findings WHERE id = ?""",
                rs -> rs.next() ? new FindingRow(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), instant(rs.getTimestamp(6)), rs.getObject(7, UUID.class), rs.getString(8)) : null,
                findingId);
        if (finding == null) {
            throw new EntityNotFoundException("Finding not found: " + findingId);
        }
        boolean suppressed = "SUPPRESSED".equals(finding.status());
        RequestRow request = jdbc.query("""
                SELECT id, status, requested_by, requested_at, exception_type, reason, compensating_control,
                       proposed_suppressed_until, owner_team_id_at_request, applied_event_id
                  FROM finding_suppression_requests WHERE finding_id = ? ORDER BY created_at DESC, id LIMIT 1""",
                rs -> rs.next() ? new RequestRow(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                        instant(rs.getTimestamp(4)), rs.getString(5), rs.getString(6), rs.getString(7),
                        instant(rs.getTimestamp(8)), rs.getObject(9, UUID.class), rs.getObject(10, UUID.class)) : null,
                findingId);
        EventRow event = !suppressed ? null : jdbc.query("""
                SELECT id, actor, created_at, owner_team_id FROM finding_events
                 WHERE finding_id = ? AND event_type = 'SUPPRESSED' ORDER BY created_at DESC, id LIMIT 1""",
                rs -> rs.next() ? new EventRow(rs.getObject(1, UUID.class), rs.getString(2), instant(rs.getTimestamp(3)),
                        rs.getObject(4, UUID.class)) : null,
                findingId);

        boolean pending = !suppressed && request != null && "REQUESTED".equals(request.status());
        // A request describes this exception only while pending or when it is the one that applied the current suppression.
        RequestRow shown = pending || (suppressed && request != null && event != null && event.id().equals(request.appliedEventId()))
                ? request : null;
        String state = pending ? "REQUESTED"
                : !suppressed ? "NONE"
                : finding.until() != null && finding.until().isBefore(Instant.now()) ? "EXPIRED" : "ACTIVE";
        OwnerAtAdd current = ownerSnapshots.ownerNow(findingId);
        return new FindingExceptionSummaryResponse(
                findingId, finding.kind(), finding.status(),
                pending ? request.type() : finding.type(),
                state,
                pending ? request.reason() : finding.reason(),
                pending ? request.control() : finding.control(),
                pending ? request.proposedUntil() : finding.until(),
                finding.ruleId(), finding.ruleName(),
                team(current == null ? null : current.teamId()),
                current == null ? null : current.status(),
                shown == null ? null : shown.status(),
                shown == null ? null : shown.requestedBy(),
                shown == null ? null : shown.requestedAt(),
                team(shown == null ? null : shown.teamAtRequest()),
                event == null ? null : event.actor(),
                event == null ? null : event.at(),
                team(event == null ? null : event.team()));
    }

    private TeamRef team(UUID id) {
        if (id == null) {
            return null;
        }
        String name = jdbc.query("SELECT name FROM team WHERE id = ?", rs -> rs.next() ? rs.getString(1) : null, id);
        return new TeamRef(id, name);
    }

    private static Instant instant(Timestamp value) {
        return value == null ? null : value.toInstant();
    }
}
