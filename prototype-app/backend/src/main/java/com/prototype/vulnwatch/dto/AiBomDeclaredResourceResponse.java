package com.prototype.vulnwatch.dto;

import java.time.Instant;
import java.util.UUID;

/** A declared AI-BOM resource (model or dataset) and its current deployment-linking state. */
public record AiBomDeclaredResourceResponse(
        UUID id,
        UUID sourceId,
        UUID bomId,
        UUID bomComponentId,
        String resourceKind,
        String name,
        String version,
        String identityKind,
        String identityValue,
        String deploymentState,
        UUID linkedArtifactId,
        String linkMethod,
        String linkReviewedBy,
        Instant linkReviewedAt,
        UUID proposedArtifactId,
        String proposedBy,
        Instant proposedAt,
        Instant firstDeclaredAt,
        Instant lastDeclaredAt,
        /**
         * The linked artifact's ownership, read at request time and never stored on the BOM row (Release 3 F1, D5).
         * Null only without the AI ownership reader; an unlinked resource is Unowned with a reason.
         */
        com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService.OwnershipEnvelope ownership
) {
    public AiBomDeclaredResourceResponse withOwnership(
            com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService.OwnershipEnvelope value) {
        return new AiBomDeclaredResourceResponse(id, sourceId, bomId, bomComponentId, resourceKind, name, version, identityKind,
                identityValue, deploymentState, linkedArtifactId, linkMethod, linkReviewedBy, linkReviewedAt, proposedArtifactId,
                proposedBy, proposedAt, firstDeclaredAt, lastDeclaredAt, value);
    }
}
