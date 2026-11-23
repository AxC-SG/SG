package com.prototype.vulnwatch.dto;

import java.time.Instant;

/**
 * A null {@code exceptionType} on a SUPPRESSED update reads as DEFERRED (an already-suppressed finding keeps its type).
 * {@code decisionState} is a {@code FindingDecisionState} name. {@code compensatingControl} is required for ACCEPTED_RISK
 * and is validated only; it is never logged or audited.
 */
public record FindingWorkflowUpdateRequest(
        String status,
        String assignedTo,
        String ownerGroup,
        Instant dueAt,
        String suppressionReason,
        Instant suppressedUntil,
        String actor,
        String exceptionType,
        String decisionState,
        String compensatingControl
) {
    public FindingWorkflowUpdateRequest(String status, String assignedTo, String ownerGroup, Instant dueAt,
                                        String suppressionReason, Instant suppressedUntil, String actor) {
        this(status, assignedTo, ownerGroup, dueAt, suppressionReason, suppressedUntil, actor, null, null, null);
    }
}
