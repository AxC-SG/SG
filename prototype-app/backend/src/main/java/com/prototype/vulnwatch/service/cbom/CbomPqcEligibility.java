package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomQuantumClass;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Which post-quantum algorithms a policy profile accepts, from the rule package's versioned eligibility table.
 *
 * <p>Only what a profile lists is accepted. Being recognised as post-quantum says what an algorithm is, not that a
 * profile approves it. A profile the table does not name (Custom) follows the default profile. A package released
 * before eligibility existed has no table and makes no eligibility decision.
 */
public record CbomPqcEligibility(String defaultProfile, Map<String, Profile> profiles) {

    /** An accepted algorithm family. A condition is something a CBOM cannot show, so it stays an evidence gap. */
    public record Accepted(String family, List<String> parameterSets, String condition) {
        public Accepted { parameterSets = List.copyOf(parameterSets); }
    }

    public record Profile(String id, String name, String authority, List<Accepted> accepted, Map<String, String> reasons) {
        public Profile {
            accepted = List.copyOf(accepted);
            reasons = Map.copyOf(reasons);
        }
    }

    /** EXCLUDED: a known use the profile does not accept. GAP: the CBOM does not say enough to decide. */
    public enum Verdict { ACCEPTED, EXCLUDED, GAP }

    public record Decision(Verdict verdict, String reason) { }

    public static final CbomPqcEligibility NONE = new CbomPqcEligibility(null, Map.of());
    private static final Decision ACCEPT = new Decision(Verdict.ACCEPTED, null);
    static final String HYBRID_PREFIX = "Hybrid ";

    public CbomPqcEligibility { profiles = Map.copyOf(profiles); }

    public boolean defined() { return !profiles.isEmpty(); }

    public Profile profile(String profileId) {
        Profile named = profileId == null ? null : profiles.get(profileId);
        return named != null ? named : profiles.get(defaultProfile);
    }

    /** The decision for one resolved algorithm; classical and symmetric algorithms are not an eligibility question. */
    public Decision decide(String profileId, CbomAlgorithmIdentity.Identity identity) {
        if (!defined() || (identity.baseClass() != CbomQuantumClass.PQC && identity.baseClass() != CbomQuantumClass.HYBRID)) return ACCEPT;
        Profile profile = profile(profileId);
        String family = identity.family();
        Accepted rule = profile.accepted().stream().filter(accepted -> accepted.family().equals(family)).findFirst().orElse(null);
        if (rule == null) {
            String reason = profile.reasons().get(family);
            return excluded(profile, reason != null ? reason : family.startsWith(HYBRID_PREFIX)
                    ? "its hybrid construction is not on the profile's list" : "it is not on the profile's list");
        }
        String set = identity.variant();
        if (set == null) {
            return family.startsWith(HYBRID_PREFIX) ? excluded(profile, "its hybrid construction is not on the profile's list")
                    : new Decision(Verdict.GAP, "the CBOM does not state a recognised " + family + " parameter set");
        }
        if (!rule.parameterSets().contains(set)) {
            return excluded(profile, "the profile requires " + String.join(" or ", rule.parameterSets()));
        }
        return rule.condition() == null ? ACCEPT : new Decision(Verdict.GAP, rule.condition());
    }

    private static Decision excluded(Profile profile, String reason) {
        return new Decision(Verdict.EXCLUDED, "not accepted by the " + profile.name() + " profile: " + reason);
    }

    /** Canonical lines for the package digest, in a fixed order. */
    List<String> digestLines() {
        List<String> lines = new ArrayList<>();
        if (!defined()) return lines;
        lines.add("eligibility-default|" + defaultProfile);
        profiles.forEach((id, profile) -> {
            lines.add("eligibility-profile|" + id + "|" + profile.name() + "|" + profile.authority());
            for (Accepted accepted : profile.accepted()) {
                lines.add("eligibility|" + id + "|" + accepted.family() + "|"
                        + accepted.parameterSets().stream().sorted().toList() + "|" + accepted.condition());
            }
            profile.reasons().forEach((family, reason) -> lines.add("eligibility-reason|" + id + "|" + family + "|" + reason));
        });
        lines.sort(null);
        return lines;
    }
}
