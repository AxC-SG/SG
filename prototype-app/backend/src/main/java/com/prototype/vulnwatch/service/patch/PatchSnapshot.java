package com.prototype.vulnwatch.service.patch;

import com.prototype.vulnwatch.domain.FixAssetStatus;
import com.prototype.vulnwatch.domain.FixRecord;
import java.time.Instant;
import java.util.List;

/**
 * A provider's view of one sync, in provider-neutral terms.
 *
 * @param complete false when any listing was truncated or failed; nothing is ever marked stale
 *                 from an incomplete snapshot
 */
public record PatchSnapshot(
        List<Device> devices,
        List<Patch> patches,
        List<Deployment> deployments,
        List<Status> statuses,
        boolean complete,
        List<String> warnings
) {

    /** @param macAddresses MAC addresses the tool reports for the device (asset dedup §7.2); may be empty */
    public record Device(String externalId, String hostname, String serialNumber, String osName, List<String> macAddresses) {
        public Device(String externalId, String hostname, String serialNumber, String osName) {
            this(externalId, hostname, serialNumber, osName, List.of());
        }

        public Device {
            macAddresses = macAddresses == null ? List.of() : List.copyOf(macAddresses.stream().filter(m -> m != null && !m.isBlank()).toList());
        }
    }

    /**
     * @param kbArticle   Microsoft KB number without the "KB" prefix, when the patch has one
     * @param cves        CVEs the tool itself attributes to the patch
     */
    public record Patch(
            String externalId,
            String kbArticle,
            String bulletinId,
            String title,
            String vendor,
            String product,
            String classification,
            String vendorSeverity,
            String severity,
            FixRecord.Ecosystem ecosystem,
            Instant releaseDate,
            boolean superseded,
            String infoUrl,
            List<String> cves
    ) {}

    public record Deployment(
            String externalId,
            String name,
            String state,
            String targetName,
            Instant startsAt,
            Instant deadlineAt
    ) {}

    public record Status(
            String deviceExternalId,
            String patchExternalId,
            FixAssetStatus status,
            String deploymentExternalId,
            Instant scheduledAt,
            Instant deadlineAt,
            Instant installedAt,
            String errorCode
    ) {}
}
