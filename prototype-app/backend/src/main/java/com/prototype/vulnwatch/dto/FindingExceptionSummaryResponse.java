package com.prototype.vulnwatch.dto;

import java.time.Instant;
import java.util.UUID;

/**
 * Everything the exception panel shows for one finding (Ownership Release 3, B7). The owner at request and the owner at
 * decision are separate snapshots, each null when the finding's domain was not canonical then; the current owner is read
 * live, as {@code currentOwnerTeam} and {@code currentOwnershipStatus} (null while the finding's domain is not canonical). {@code compensatingControl} travels only here, on a role-gated endpoint, never on a finding
 * list or the workflow response.
 *
 * @param exceptionState ACTIVE (applied, in force), EXPIRED (applied, past its expiry), REQUESTED (a request is
 *                       pending) or NONE
 */
public record FindingExceptionSummaryResponse(
        UUID findingId,
        String findingKind,
        String findingStatus,
        String exceptionType,
        String exceptionState,
        String reason,
        String compensatingControl,
        Instant suppressedUntil,
        UUID suppressionRuleId,
        String suppressionRuleName,
        TeamRef currentOwnerTeam,
        String currentOwnershipStatus,
        String requestStatus,
        String requestedBy,
        Instant requestedAt,
        TeamRef ownerTeamAtRequest,
        String decidedBy,
        Instant decidedAt,
        TeamRef ownerTeamAtDecision
) {
    public record TeamRef(UUID id, String name) { }
}
