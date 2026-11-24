package com.prototype.vulnwatch.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record FindingBulkWorkflowRequest(
        List<UUID> findingIds,
        Boolean applyToFiltered,
        List<String> severity,
        List<String> status,
        List<String> decisionState,
        List<String> matchMethod,
        List<String> vexStatus,
        List<String> vexFreshness,
        List<String> vexProvider,
        Double minConfidence,
        String vulnerabilityId,
        String packageName,
        String ecosystem,
        String workflowStatus,
        String assignedTo,
        Instant dueAt,
        String suppressionReason,
        Instant suppressedUntil,
        String actor,
        String exceptionType,
        String targetDecisionState,
        String compensatingControl,
        UUID assigneePrincipalId,
        String ownerGroup
) {
    public FindingBulkWorkflowRequest(
            List<UUID> findingIds, Boolean applyToFiltered, List<String> severity, List<String> status,
            List<String> decisionState, List<String> matchMethod, List<String> vexStatus, List<String> vexFreshness,
            List<String> vexProvider, Double minConfidence, String vulnerabilityId, String packageName, String ecosystem,
            String workflowStatus, String assignedTo, Instant dueAt, String suppressionReason, Instant suppressedUntil,
            String actor, String exceptionType, String targetDecisionState, String compensatingControl) {
        this(findingIds, applyToFiltered, severity, status, decisionState, matchMethod, vexStatus, vexFreshness,
                vexProvider, minConfidence, vulnerabilityId, packageName, ecosystem, workflowStatus, assignedTo, dueAt,
                suppressionReason, suppressedUntil, actor, exceptionType, targetDecisionState, compensatingControl, null, null);
    }

    public FindingBulkWorkflowRequest(
            List<UUID> findingIds, Boolean applyToFiltered, List<String> severity, List<String> status,
            List<String> decisionState, List<String> matchMethod, List<String> vexStatus, List<String> vexFreshness,
            List<String> vexProvider, Double minConfidence, String vulnerabilityId, String packageName, String ecosystem,
            String workflowStatus, String assignedTo, Instant dueAt, String suppressionReason, Instant suppressedUntil,
            String actor) {
        this(findingIds, applyToFiltered, severity, status, decisionState, matchMethod, vexStatus, vexFreshness,
                vexProvider, minConfidence, vulnerabilityId, packageName, ecosystem, workflowStatus, assignedTo, dueAt,
                suppressionReason, suppressedUntil, actor, null, null, null, null, null);
    }
}
