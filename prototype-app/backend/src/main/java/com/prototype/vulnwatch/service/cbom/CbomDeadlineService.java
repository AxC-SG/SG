package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomRiskFinding;
import java.time.LocalDate;
import java.util.List;

/**
 * Stamps CBOM findings with their migration deadline and recommended replacement under the tenant's
 * PQC policy profile (plan B6).
 *
 * <p>A quantum-vulnerable finding is due on the profile's deprecation date for its function (key
 * establishment for encryption and anything without its own deadline). Classically weak algorithms
 * and short keys are unsafe today, so they carry a replacement but no profile date: the remediation
 * SLA applies. An algorithm the profile does not accept is due on the same date as the classical
 * algorithms, because that is when the move to accepted algorithms must be complete. Every stamped finding records the profile it was stamped under.
 */
public final class CbomDeadlineService {

    public record Stamp(LocalDate dueDate, String profileId, String replacement) { }

    private CbomDeadlineService() { }

    public static void stamp(List<CbomRiskFinding> findings, CbomCryptoFunctionClass function,
                             PqcPolicyProfileService.Profile profile) {
        if (profile == null) return;
        for (CbomRiskFinding finding : findings) {
            Stamp stamp = stamp(finding.getRuleId(), function, profile);
            if (stamp == null) continue;
            finding.setDueDate(stamp.dueDate());
            finding.setProfileId(stamp.profileId());
            finding.setRecommendedReplacement(stamp.replacement());
        }
    }

    /** Null for rules that are not about replacing an algorithm (certificates, protocols, material). */
    public static Stamp stamp(String ruleId, CbomCryptoFunctionClass function, PqcPolicyProfileService.Profile profile) {
        boolean cnsa = profile.id().startsWith("CNSA");
        return switch (ruleId) {
            case "CBOM-QUANTUM-VULNERABLE" -> new Stamp(due(function, profile), profile.id(), pqcReplacement(function, cnsa));
            case "CBOM-PQC-TRANSITION" -> new Stamp(due(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, profile), profile.id(),
                    "Disable classical-only key exchange; offer " + (cnsa ? "ML-KEM-1024" : "X25519MLKEM768") + " only.");
            case "CBOM-PROFILE-NOT-ACCEPTED" -> new Stamp(due(function, profile), profile.id(), acceptedReplacement(function, cnsa));
            case "CBOM-WEAK-ALGORITHM" -> new Stamp(null, profile.id(), weakReplacement(function, cnsa));
            case "CBOM-WEAK-KEY" -> new Stamp(null, profile.id(), function == CbomCryptoFunctionClass.ENCRYPTION
                    || function == CbomCryptoFunctionClass.HASH_MAC
                    ? (cnsa ? "AES-256" : "A 128-bit or larger symmetric key (AES-256 preferred).")
                    : "A key of at least " + profile.minimumClassicalBits() + " bits now, then " + pqcReplacement(function, cnsa));
            case "CBOM-CERT-WEAK-SIGNATURE" -> new Stamp(null, profile.id(), cnsa ? "Reissue signed with ML-DSA-87."
                    : "Reissue with SHA-256 or stronger (ML-DSA-65 once your CA supports it).");
            default -> null;
        };
    }

    private static LocalDate due(CbomCryptoFunctionClass function, PqcPolicyProfileService.Profile profile) {
        PqcPolicyProfileService.Deadline deadline = profile.deadlines().get(
                function == CbomCryptoFunctionClass.SIGNATURE ? CbomCryptoFunctionClass.SIGNATURE : CbomCryptoFunctionClass.KEY_ESTABLISHMENT);
        if (deadline == null) return null;
        return deadline.deprecateAfter() != null ? deadline.deprecateAfter() : deadline.disallowAfter();
    }

    static String pqcReplacement(CbomCryptoFunctionClass function, boolean cnsa) {
        if (function == null) function = CbomCryptoFunctionClass.KEY_ESTABLISHMENT;
        return switch (function) {
            case SIGNATURE -> cnsa ? "ML-DSA-87 (LMS or XMSS for firmware signing)."
                    : "ML-DSA-65 (SLH-DSA for long-lived signing keys).";
            case ENCRYPTION -> cnsa ? "ML-KEM-1024 to establish an AES-256-GCM key."
                    : "ML-KEM-768 to establish a key for an AEAD such as AES-256-GCM.";
            default -> cnsa ? "ML-KEM-1024." : "X25519MLKEM768 (hybrid) now, then ML-KEM-768.";
        };
    }

    /** Accepted now, so a hybrid is named only where the profile lists it. */
    private static String acceptedReplacement(CbomCryptoFunctionClass function, boolean cnsa) {
        return function == CbomCryptoFunctionClass.KEY_ESTABLISHMENT
                ? (cnsa ? "ML-KEM-1024." : "ML-KEM-768, alone or in X25519MLKEM768.")
                : function == CbomCryptoFunctionClass.ENCRYPTION ? "AES-256-GCM."
                : function == CbomCryptoFunctionClass.SIGNATURE || function == CbomCryptoFunctionClass.HASH_MAC ? weakReplacement(function, cnsa)
                : "An algorithm that the profile accepts.";
    }

    static String weakReplacement(CbomCryptoFunctionClass function, boolean cnsa) {
        if (function == CbomCryptoFunctionClass.HASH_MAC) return cnsa ? "SHA-384 or SHA-512." : "SHA-256, SHA-384 or SHA-3.";
        if (function == CbomCryptoFunctionClass.SIGNATURE) return pqcReplacement(function, cnsa);
        return cnsa ? "AES-256-GCM." : "AES-256-GCM or ChaCha20-Poly1305.";
    }
}
