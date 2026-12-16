package com.prototype.vulnwatch.dto;

import com.prototype.vulnwatch.domain.FindingDecisionState;
import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingCreationSource;
import com.prototype.vulnwatch.domain.FindingStatus;
import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

public record FindingResponse(
        UUID id,
        String displayId,
        UUID componentId,
        String assetName,
        String assetIdentifier,
        String assetType,
        String packageName,
        String packageVersion,
        String vulnerabilityId,
        String source,
        FindingCreationSource creationSource,
        String severity,
        boolean inKev,
        Double epss,
        double riskScore,
        double confidenceScore,
        String matchedBy,
        /** Display name of the assignee principal ({@code assigneePrincipalId}), a workspace member. */
        String assigneeName,
        Instant dueAt,
        String suppressionReason,
        Instant suppressedUntil,
        String evidence,
        String precedenceTrace,
        String vexStatus,
        String vexProvider,
        String vexFreshness,
        UUID matchedVexAssertionId,
        String impactReason,
        Instant firstObservedAt,
        Instant lastObservedAt,
        FindingDecisionState decisionState,
        FindingStatus status,
        Instant updatedAt,
        String eolSlug,
        String eolCycle,
        LocalDate eolDate,
        Boolean isEol,
        Integer eolDaysRemaining,
        String incidentId,
        String incidentStatus,
        /**
         * The Findings Score rules that set {@code riskScore}, strongest first, as stored with it by
         * {@code FindingRiskService}. Empty when no rule matched or the finding has not been scored yet.
         */
        java.util.List<com.prototype.vulnwatch.service.FindingRisk.Reason> riskReasons,
        /** When Risk last changed; null until the finding is first scored. */
        Instant riskScoredAt,
        UUID suppressedByRuleId,
        String suppressedByRuleName,
        Integer consecutiveMisses,
        Instant autoCloseEligibleAt,
        Instant closedAt,
        String closedBy,
        FindingCloseReason closedReason,
        UUID closedRuleId,
        java.util.Map<String, String> ownership,
        /**
         * Declared AI-BOM resources (models/datasets) this finding transitively affects, per
         * {@code ai_bom_resource_vulnerability_links}. Empty for the vast majority of findings;
         * batch-loaded per page, never per-row.
         */
        java.util.List<AffectedAiResourceSummary> affectedAiResources,
        String intelligenceEligibility,
        UUID intelligenceReleaseId,
        long intelligenceRevision,
        UUID intelligenceMergedIntoId,
        /** VULNERABILITY, AI_POSTURE, AI_EXPOSURE or CRYPTO. */
        String findingKind,
        String workflowSubstate,
        String targetState,
        boolean verificationRequired,
        String verificationStatus,
        String verificationEvidence,
        Instant verificationRequestedAt,
        Instant verificationCompletedAt,
        String verificationActor,
        /** DEFERRED, FALSE_POSITIVE or ACCEPTED_RISK on a SUPPRESSED finding; null otherwise. */
        String exceptionType,
        /** The assigned application principal (an active workspace member), or null. Release 3 F8. */
        UUID assigneePrincipalId,
        /** The vulnerability is a malicious package (OSV {@code MAL-} ID): remove it, do not upgrade. */
        boolean malicious,
        /** {@code AiSoftwareCatalog} class of the component (for example AI_GATEWAY), or null when not AI software. */
        String aiSoftwareClass
) {
    @com.fasterxml.jackson.annotation.JsonProperty("exposures")
    public com.fasterxml.jackson.databind.JsonNode exposures() {
        try { return new com.fasterxml.jackson.databind.ObjectMapper().readTree(evidence == null ? "{}" : evidence).path("exposures"); }
        catch (Exception ignored) { return com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.arrayNode(); }
    }
    @com.fasterxml.jackson.annotation.JsonProperty("scope")
    public String scope() { return exposures().isArray() ? "APPLICATION_COMPONENT" : "EXPOSURE"; }
}
