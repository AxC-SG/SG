package com.prototype.vulnwatch.dto;

import java.time.Instant;
import java.util.UUID;

public record HostFindingResponse(
        UUID id,
        String displayId,
        String vulnerabilityId,
        String packageName,
        String packageVersion,
        String severity,
        String status,
        String decisionState,
        Double riskScore,
        Double confidenceScore,
        String matchedBy,
        /** Display name of the finding's assignee, a workspace member. */
        String assigneeName,
        String creationSource,
        Instant dueAt,
        Instant firstObservedAt,
        Instant lastObservedAt,
        /** DEFERRED, FALSE_POSITIVE or ACCEPTED_RISK on a SUPPRESSED finding; null otherwise. */
        String exceptionType
) {
}
