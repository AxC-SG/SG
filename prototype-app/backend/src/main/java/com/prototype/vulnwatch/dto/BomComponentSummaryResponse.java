package com.prototype.vulnwatch.dto;

import java.util.List;

public record BomComponentSummaryResponse(
        String componentId,
        String packageName,
        String version,
        String purl,
        String ecosystem,
        String license,
        String assetId,
        String assetName,
        List<String> bomTypes,
        boolean isEol,
        String eolDate,
        int criticalCveCount,
        int highCveCount,
        int mediumCveCount,
        int lowCveCount,
        int totalCveCount,
        String correlationState,
        String riskLevel,
        int findingCount,
        int criticalFindingCount,
        int highFindingCount,
        // What BOM evidence says about this component's presence: SUPPORTED, CONFLICTING,
        // WITHDRAWN or LEGACY_UNKNOWN. Distinct from its ACTIVE/RETIRED status, which is
        // presence itself. CONFLICTING in particular needs a human to adjudicate, so it has
        // to be visible.
        String bomEvidenceState,
        List<String> directDependencyKeys,
        boolean expiredCertificate,
        // A cryptographic asset's relationships, exactly as its Relationships tab lists them. Null on other rows.
        List<CbomVisibilityDtos.Relationship> cryptoRelationships
) {
    /** Compatibility for callers without certificate lifecycle data. */
    public BomComponentSummaryResponse(String componentId, String packageName, String version, String purl, String ecosystem, String license, String assetId, String assetName, List<String> bomTypes, boolean isEol, String eolDate, int criticalCveCount, int highCveCount, int mediumCveCount, int lowCveCount, int totalCveCount, String correlationState, String riskLevel, int findingCount, int criticalFindingCount, int highFindingCount, String bomEvidenceState, List<String> directDependencyKeys) {
        this(componentId, packageName, version, purl, ecosystem, license, assetId, assetName, bomTypes, isEol, eolDate, criticalCveCount, highCveCount, mediumCveCount, lowCveCount, totalCveCount, correlationState, riskLevel, findingCount, criticalFindingCount, highFindingCount, bomEvidenceState, directDependencyKeys, false, null);
    }

    /** A document advisory reference alone does not establish applicability. */
    @com.fasterxml.jackson.annotation.JsonProperty("vulnerable")
    public boolean vulnerable() {
        return (totalCveCount > 0 && !"DOCUMENT_LINK".equals(correlationState)) || findingCount > 0;
    }
}
