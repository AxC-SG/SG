package com.prototype.vulnwatch.service.ownership;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * Binds an anomaly approval to the run that was held (STRIDE review, Release 3 finding 3). A held run records a digest of
 * the changes it proposed in the kill switch's pause reason; the admin's approval carries that digest forward, and the next
 * run consumes the approval only when the changes it now proposes hash to the same value. Any other run discards the
 * approval and is judged by the gate again, so an approval can no longer wave through whatever a later run proposes.
 */
final class AnomalyApprovalBinding {

    /** The reason of an ACTIVE kill switch after an approval; followed by a space and the held run's digest. */
    static final String APPROVED = "ANOMALY_APPROVED";
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{32}");

    private AnomalyApprovalBinding() { }

    /** A stable digest of the proposed change keys, independent of their order. */
    static String digest(Collection<String> changeKeys) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            changeKeys.stream().sorted().forEach(key -> {
                sha.update(key.getBytes(StandardCharsets.UTF_8));
                sha.update((byte) '\n');
            });
            return HexFormat.of().formatHex(sha.digest()).substring(0, 32);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** The ACTIVE-state reason that records an approval of the held run with {@code digest}. */
    static String approvedReason(String digest) {
        return digest == null ? APPROVED : APPROVED + " " + digest;
    }

    /** The digest at the end of a pause reason such as {@code ANOMALY AI_GRID <digest>}; null when there is none. */
    static String digestOf(String pauseReason) {
        if (pauseReason == null) return null;
        int space = pauseReason.lastIndexOf(' ');
        String last = space < 0 ? "" : pauseReason.substring(space + 1);
        return DIGEST.matcher(last).matches() ? last : null;
    }
}
