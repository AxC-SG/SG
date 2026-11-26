package com.prototype.vulnwatch.dto;

import java.time.Instant;
import java.util.UUID;

public record AssetResponse(
        UUID id,
        String type,
        String name,
        String identifier,
        String serviceName,
        String environment,
        String ownerTeam,
        String ownerEmail,
        String businessCriticality,
        String state,
        Instant lastInventoryAt,
        Instant lastCmdbSyncAt,
        /**
         * Resolved ownership envelope (ownership plan §7.5, §9.3): the effective owner. The raw {@code ownerTeam}/
         * {@code ownerEmail} above are observed CMDB evidence only and never decide the owner.
         */
        com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Summary ownership
) {
}
