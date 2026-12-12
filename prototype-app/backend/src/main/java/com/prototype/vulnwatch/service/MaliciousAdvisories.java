package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.Vulnerability;
import java.util.Locale;

/**
 * A vulnerability is a malicious package when its canonical ID is an OSV {@code MAL-} ID. OSV imports
 * the OpenSSF malicious-packages data and GitHub malware advisories under {@code MAL-} IDs, and the
 * OSV projection keeps that ID as the canonical one, so the ID alone is the fact every surface reads.
 */
public final class MaliciousAdvisories {

    /** Workflow sub-state of an OPEN malicious finding whose package is gone but whose credentials are not yet confirmed rotated. */
    public static final String REMOVED_PENDING_ROTATION = "REMOVED_PENDING_ROTATION";

    private MaliciousAdvisories() { }

    public static boolean isMaliciousId(String externalId) {
        return externalId != null && externalId.trim().toUpperCase(Locale.ROOT).startsWith("MAL-");
    }

    public static boolean isMalicious(Vulnerability vulnerability) {
        return vulnerability != null && isMaliciousId(vulnerability.getExternalId());
    }

    public static boolean isMalicious(Finding finding) {
        return finding != null && isMalicious(finding.getVulnerability());
    }

    public static boolean awaitingRotation(Finding finding) {
        return finding != null && REMOVED_PENDING_ROTATION.equals(finding.getWorkflowSubstate());
    }
}
