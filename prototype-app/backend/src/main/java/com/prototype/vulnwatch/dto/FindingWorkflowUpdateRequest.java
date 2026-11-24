package com.prototype.vulnwatch.dto;

import java.time.Instant;
import java.util.UUID;

/**
 * A null {@code exceptionType} on a SUPPRESSED update reads as DEFERRED (an already-suppressed finding keeps its type).
 * {@code decisionState} is a {@code FindingDecisionState} name. {@code compensatingControl} is required for ACCEPTED_RISK
 * and is validated only; it is never logged or audited. {@code assigneePrincipalId} is an active member of the workspace
 * (Release 3 F8) and never changes ownership. {@code ownerGroup} is the legacy free-text group: a finding whose domain is
 * canonical rejects it with 409.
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
        String compensatingControl,
        UUID assigneePrincipalId
) {
    public FindingWorkflowUpdateRequest(String status, String assignedTo, String ownerGroup, Instant dueAt,
                                        String suppressionReason, Instant suppressedUntil, String actor, String exceptionType,
                                        String decisionState, String compensatingControl) {
        this(status, assignedTo, ownerGroup, dueAt, suppressionReason, suppressedUntil, actor, exceptionType, decisionState,
                compensatingControl, null);
    }

    public FindingWorkflowUpdateRequest(String status, String assignedTo, String ownerGroup, Instant dueAt,
                                        String suppressionReason, Instant suppressedUntil, String actor) {
        this(status, assignedTo, ownerGroup, dueAt, suppressionReason, suppressedUntil, actor, null, null, null, null);
    }
}
