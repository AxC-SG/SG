package com.prototype.vulnwatch.service.vulningestion;

import com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected;
import com.prototype.vulnwatch.domain.VersionScheme;
import java.util.ArrayList;
import java.util.List;

/** Converts OSV event intervals without interpreting commit hashes as package versions. */
final class OsvAffectedRanges {
    record Interval(String exact, String start, String end, boolean endInclusive, VersionScheme scheme) {}

    static List<Interval> intervals(OsvAffected affected) {
        var result = new ArrayList<Interval>();
        String ecosystem = affected.getPackage_info() == null ? "" : affected.getPackage_info().getEcosystem();
        VersionScheme scheme = switch (ecosystem == null ? "" : ecosystem) {
            case "npm", "Go", "crates.io", "NuGet" -> VersionScheme.SEMVER;
            case "Maven" -> VersionScheme.MAVEN;
            case "PyPI" -> VersionScheme.PEP440;
            default -> VersionScheme.UNKNOWN;
        };
        if (ecosystem != null && (ecosystem.equals("Debian") || ecosystem.startsWith("Debian:")
                || ecosystem.equals("Ubuntu") || ecosystem.startsWith("Ubuntu:"))) scheme = VersionScheme.DPKG;
        if (affected.getVersions() != null) {
            for (String version : affected.getVersions()) {
                if (version != null && !version.isBlank()) result.add(new Interval(version, null, null, false, scheme));
            }
        }
        if (affected.getRanges() == null) return result;
        for (var range : affected.getRanges()) {
            boolean semver = "SEMVER".equals(range.getType());
            // Package ecosystems without a dedicated comparator (GitHub Actions, RubyGems, Packagist, Pub, Hex) keep their
            // ECOSYSTEM ranges, compared generically; other ecosystems with no comparator are skipped.
            boolean packageEcosystem = com.prototype.vulnwatch.util.IdentityUtil.purlTypeForOsvEcosystem(ecosystem) != null;
            if (!semver && !("ECOSYSTEM".equals(range.getType()) && (scheme != VersionScheme.UNKNOWN || packageEcosystem))) continue;
            VersionScheme comparator = semver ? VersionScheme.SEMVER : scheme;
            if (range.getEvents() == null) continue;
            String start = null;
            boolean open = false;
            for (var event : range.getEvents()) {
                int fields = (event.getIntroduced() == null ? 0 : 1) + (event.getFixed() == null ? 0 : 1)
                        + (event.getLast_affected() == null ? 0 : 1) + (event.getLimit() == null ? 0 : 1);
                if (fields != 1) throw new IllegalArgumentException("OSV event must have exactly one supported boundary");
                if (event.getIntroduced() != null) {
                    if (open) throw new IllegalArgumentException("OSV interval has overlapping introduced events");
                    start = "0".equals(event.getIntroduced()) ? null : event.getIntroduced();
                    open = true;
                } else if (event.getFixed() != null || event.getLast_affected() != null || event.getLimit() != null) {
                    String end = event.getFixed() != null ? event.getFixed() : event.getLast_affected() != null ? event.getLast_affected() : event.getLimit();
                    if (!open) {
                        if (event.getLast_affected() != null) {
                            // Some historical feeds repeat last_affected without reopening a range.
                            // The endpoint itself is an affected version; infer no interval before it.
                            result.add(new Interval(event.getLast_affected(),null,null,false,comparator));
                            continue;
                        }
                        // An additional negative boundary establishes no new affected range.
                        // Ignore it only when it cannot contradict any retained positive claim.
                        if (!result.isEmpty() && result.stream().allMatch(value -> definitelyOutside(end,value))) continue;
                        throw new IllegalArgumentException("OSV interval closes without an introduced event");
                    }
                    result.add(new Interval(null, start, end, event.getLast_affected() != null, comparator));
                    open = false;
                }
            }
            if (open) result.add(new Interval(null, start, null, false, comparator));
        }
        // OSV also enumerates versions already covered by its authoritative intervals.
        // Retain exact versions outside those intervals, and every version with an unknown comparator.
        var ranges = result.stream().filter(value -> value.exact() == null).toList();
        return result.stream().distinct().filter(value -> value.exact() == null || ranges.stream().noneMatch(range ->
                range.scheme() != VersionScheme.UNKNOWN && range.scheme() == value.scheme()
                && coveredBy(value.exact(),range))).toList();
    }

    private static boolean coveredBy(String version,Interval range) {
        try {
            return com.prototype.vulnwatch.util.VersionUtil.matches(version,null,range.start(),true,
                    range.end(),range.endInclusive(),null,null,range.scheme());
        } catch(IllegalArgumentException legacyVersion) {
            // Historical registry versions may predate their ecosystem's current grammar.
            // Failure to prove redundancy must retain the exact source claim.
            return false;
        }
    }

    private static boolean definitelyOutside(String version,Interval claim) {
        try {
            return !com.prototype.vulnwatch.util.VersionUtil.matches(version,claim.exact(),claim.start(),true,
                    claim.end(),claim.endInclusive(),null,null,claim.scheme());
        } catch(IllegalArgumentException undefined) { return false; }
    }
}
