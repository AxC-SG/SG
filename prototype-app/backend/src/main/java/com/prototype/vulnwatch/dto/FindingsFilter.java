package com.prototype.vulnwatch.dto;

import java.util.List;
import java.util.UUID;

/**
 * Canonical findings filter contract shared by records, analytics, and future
 * saved/shared queue definitions.
 */
public record FindingsFilter(
        List<String> severity,
        List<String> status,
        List<String> decisionState,
        List<String> creationSource,
        List<String> matchMethod,
        List<String> vexStatus,
        List<String> vexFreshness,
        List<String> vexProvider,
        Double minConfidence,
        String vulnerabilityId,
        String packageName,
        String ecosystem,
        UUID assigneePrincipalId,
        Boolean unassignedOnly,
        Boolean incidentLinked,
        String dueDateBand,
        String assetName,
        Boolean patchAvailable,
        String suppressedUntilBand,
        List<String> assetType,
        String groupField,
        String groupValue,
        /**
         * Finding kinds to include. Null or empty means every in-scope kind, which keeps the All
         * Findings view inclusive; the software-vulnerability view selects VULNERABILITY
         * explicitly. Cannot be inferred from vulnerabilityId, which the projection populates
         * with a CVE id or an AI policy id depending on the kind.
         */
        List<String> findingKind,
        /**
         * Restricts to findings transitively affecting one of these declared AI-BOM resource
         * ids ({@code ai_bom_resource_vulnerability_links.declared_resource_id}). Null or empty
         * means no restriction.
         */
        List<String> affectedAiResourceId,
        /**
         * {@code true} restricts to findings affecting any declared AI resource at all;
         * {@code false} restricts to findings affecting none. Null means no restriction.
         * Independent of {@link #affectedAiResourceId} -- both apply (ANDed) if both are set.
         */
        Boolean hasAffectedAiResource,
        /**
         * Canonical owner team (stable ID) and resolved ownership status (OWNED, UNOWNED, CONFLICT), ownership plan §9.7.
         * Only CORE (VULNERABILITY) findings can match. Supported on
         * cursor (projection) paging; offset/JPA paging rejects them rather than returning a different result set.
         */
        UUID ownerTeamId,
        String ownershipStatus,
        /**
         * Exception filters (Ownership Release 3, B7). {@code exceptionType} and {@code exceptionState} select SUPPRESSED
         * findings by their type (a null stored type reads as DEFERRED) and by ACTIVE, EXPIRED or REQUESTED;
         * {@code suppressionRuleId} selects findings a rule suppressed; {@code expiringWithinDays} selects SUPPRESSED
         * findings whose expiry falls within that many days from now. Each is exception state, never ownership.
         */
        List<String> exceptionType,
        List<String> exceptionState,
        UUID suppressionRuleId,
        Integer expiringWithinDays,
        /** {@code true} restricts to malicious-package findings (OSV {@code MAL-} IDs), {@code false} excludes them. */
        Boolean malicious,
        /**
         * {@code true} restricts to VULNERABILITY findings on AI software: a declared AI-BOM resource is affected, or the
         * component is in {@code AiSoftwareCatalog}. Cursor (projection) paging only, like the ownership filters.
         */
        Boolean aiSoftware
) {
    /** Backward-compatible constructor for call sites predating the malicious and AI-software filters. */
    public FindingsFilter(
            List<String> severity, List<String> status, List<String> decisionState, List<String> creationSource,
            List<String> matchMethod, List<String> vexStatus, List<String> vexFreshness, List<String> vexProvider,
            Double minConfidence, String vulnerabilityId, String packageName, String ecosystem,
            UUID assigneePrincipalId, Boolean unassignedOnly, Boolean incidentLinked, String dueDateBand, String assetName,
            Boolean patchAvailable, String suppressedUntilBand, List<String> assetType,
            String groupField, String groupValue, List<String> findingKind, List<String> affectedAiResourceId,
            Boolean hasAffectedAiResource, UUID ownerTeamId, String ownershipStatus,
            List<String> exceptionType, List<String> exceptionState, UUID suppressionRuleId, Integer expiringWithinDays
    ) {
        this(severity, status, decisionState, creationSource, matchMethod, vexStatus, vexFreshness, vexProvider, minConfidence,
                vulnerabilityId, packageName, ecosystem, assigneePrincipalId, unassignedOnly, incidentLinked, dueDateBand,
                assetName, patchAvailable, suppressedUntilBand, assetType, groupField, groupValue, findingKind,
                affectedAiResourceId, hasAffectedAiResource, ownerTeamId, ownershipStatus, exceptionType, exceptionState,
                suppressionRuleId, expiringWithinDays, null, null);
    }

    /** Backward-compatible constructor for call sites predating the exception filters. */
    public FindingsFilter(
            List<String> severity, List<String> status, List<String> decisionState, List<String> creationSource,
            List<String> matchMethod, List<String> vexStatus, List<String> vexFreshness, List<String> vexProvider,
            Double minConfidence, String vulnerabilityId, String packageName, String ecosystem,
            UUID assigneePrincipalId, Boolean unassignedOnly, Boolean incidentLinked, String dueDateBand, String assetName,
            Boolean patchAvailable, String suppressedUntilBand, List<String> assetType,
            String groupField, String groupValue, List<String> findingKind, List<String> affectedAiResourceId,
            Boolean hasAffectedAiResource, UUID ownerTeamId, String ownershipStatus
    ) {
        this(severity, status, decisionState, creationSource, matchMethod, vexStatus, vexFreshness, vexProvider, minConfidence,
                vulnerabilityId, packageName, ecosystem, assigneePrincipalId, unassignedOnly, incidentLinked, dueDateBand,
                assetName, patchAvailable, suppressedUntilBand, assetType, groupField, groupValue, findingKind,
                affectedAiResourceId, hasAffectedAiResource, ownerTeamId, ownershipStatus, null, null, null, null);
    }

    /** True when any exception filter is set. */
    public boolean hasExceptionFilter() {
        return (exceptionType != null && !exceptionType.isEmpty()) || (exceptionState != null && !exceptionState.isEmpty())
                || suppressionRuleId != null || expiringWithinDays != null;
    }

    /** Backward-compatible constructor for call sites predating the ownership filters. */
    public FindingsFilter(
            List<String> severity, List<String> status, List<String> decisionState, List<String> creationSource,
            List<String> matchMethod, List<String> vexStatus, List<String> vexFreshness, List<String> vexProvider,
            Double minConfidence, String vulnerabilityId, String packageName, String ecosystem,
            UUID assigneePrincipalId, Boolean unassignedOnly, Boolean incidentLinked, String dueDateBand, String assetName,
            Boolean patchAvailable, String suppressedUntilBand, List<String> assetType,
            String groupField, String groupValue, List<String> findingKind, List<String> affectedAiResourceId,
            Boolean hasAffectedAiResource
    ) {
        this(severity, status, decisionState, creationSource, matchMethod, vexStatus, vexFreshness, vexProvider, minConfidence,
                vulnerabilityId, packageName, ecosystem, assigneePrincipalId, unassignedOnly, incidentLinked, dueDateBand,
                assetName, patchAvailable, suppressedUntilBand, assetType, groupField, groupValue, findingKind,
                affectedAiResourceId, hasAffectedAiResource, null, null, null, null, null, null);
    }

    /** True when the canonical ownership filters are set. */
    public boolean hasOwnershipFilter() {
        return ownerTeamId != null || (ownershipStatus != null && !ownershipStatus.isBlank());
    }

    public FindingsFilter(
        List<String> severity,
        List<String> status,
        List<String> decisionState,
        List<String> creationSource,
        List<String> matchMethod,
        List<String> vexStatus,
        List<String> vexFreshness,
        List<String> vexProvider,
        Double minConfidence,
        String vulnerabilityId,
        String packageName,
        String ecosystem,
        UUID assigneePrincipalId,
        Boolean unassignedOnly,
        Boolean incidentLinked,
        String dueDateBand,
        String assetName,
        Boolean patchAvailable,
        String suppressedUntilBand,
        List<String> assetType
    ) {
        this(severity, status, decisionState, creationSource, matchMethod, vexStatus, vexFreshness, vexProvider, minConfidence, vulnerabilityId, packageName, ecosystem, assigneePrincipalId, unassignedOnly, incidentLinked, dueDateBand, assetName, patchAvailable, suppressedUntilBand, assetType, null, null, null, null, null);
    }

    /** Backward-compatible constructor for call sites predating the AI-resource filters. */
    public FindingsFilter(
            List<String> severity,
            List<String> status,
            List<String> decisionState,
            List<String> creationSource,
            List<String> matchMethod,
            List<String> vexStatus,
            List<String> vexFreshness,
            List<String> vexProvider,
            Double minConfidence,
            String vulnerabilityId,
            String packageName,
            String ecosystem,
            UUID assigneePrincipalId,
            Boolean unassignedOnly,
            Boolean incidentLinked,
            String dueDateBand,
            String assetName,
            Boolean patchAvailable,
            String suppressedUntilBand,
            List<String> assetType,
            String groupField,
            String groupValue,
            List<String> findingKind
    ) {
        this(
                severity, status, decisionState, creationSource, matchMethod, vexStatus, vexFreshness,
                vexProvider, minConfidence, vulnerabilityId, packageName, ecosystem, assigneePrincipalId,
                unassignedOnly, incidentLinked, dueDateBand, assetName, patchAvailable,
                suppressedUntilBand, assetType, groupField, groupValue, findingKind, null, null
        );
    }

    /** Backward-compatible constructor for call sites predating the {@code assetType} filter. */
    public FindingsFilter(
            List<String> severity,
            List<String> status,
            List<String> decisionState,
            List<String> creationSource,
            List<String> matchMethod,
            List<String> vexStatus,
            List<String> vexFreshness,
            List<String> vexProvider,
            Double minConfidence,
            String vulnerabilityId,
            String packageName,
            String ecosystem,
            UUID assigneePrincipalId,
            Boolean unassignedOnly,
            Boolean incidentLinked,
            String dueDateBand,
            String assetName,
            Boolean patchAvailable,
            String suppressedUntilBand
    ) {
        this(
                severity, status, decisionState, creationSource, matchMethod, vexStatus, vexFreshness,
                vexProvider, minConfidence, vulnerabilityId, packageName, ecosystem, assigneePrincipalId,
                unassignedOnly, incidentLinked, dueDateBand, assetName, patchAvailable,
                suppressedUntilBand, null
        );
    }
}
