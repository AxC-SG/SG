package com.prototype.vulnwatch.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record SoftwareIdentitySummaryResponse(
        UUID id,
        String displayName,
        String canonicalKey,
        String vendor,
        String product,
        String normalizedKey,
        List<String> assetTypes,
        List<String> ecosystems,
        List<String> sourceSystems,
        String eolSlug,
        boolean mappingConfirmed,
        boolean needsEolMapping,
        long assetCount,
        long componentCount,
        long versionCount,
        long eolComponentCount,
        long nearEolComponentCount,
        long unknownEolComponentCount,
        long openFindingCount,
        long criticalFindingCount,
        long highFindingCount,
        long openVulnerabilityCount,
        Instant lastObservedAt,
        /** {@code AiSoftwareCatalog} class when the identity is AI software (its home is AI Inventory); else null. */
        String aiSoftwareClass,
        /** Key of its "AI tools on endpoints" entry in AI Inventory, for catalogued host applications; else null. */
        String aiEndpointToolKey
) {
}
