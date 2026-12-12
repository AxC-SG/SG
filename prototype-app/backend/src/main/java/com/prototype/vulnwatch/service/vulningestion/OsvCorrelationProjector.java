package com.prototype.vulnwatch.service.vulningestion;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvEvent;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvRange;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilityTargetType;
import com.prototype.vulnwatch.domain.VersionScheme;
import com.prototype.vulnwatch.service.MaliciousAdvisories;
import com.prototype.vulnwatch.service.ObservationIngestionService;
import com.prototype.vulnwatch.service.VulnerabilityIntelligenceService.ObservationUpsertRequest;
import com.prototype.vulnwatch.util.IdentityUtil;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Turns OSV records into ordinary staged intelligence: one {@code osv} observation and one
 * {@code ADVISORY_PACKAGE} target per affected version range, keyed like GHSA targets, so the
 * existing correlation matches them to every tenant's inventory. {@code GHSA-} records are skipped
 * because the GHSA feed owns them; non-package ecosystems (Linux distributions) are skipped because
 * inventory does not carry their coordinates.
 */
@Service
public class OsvCorrelationProjector {

    static final String SOURCE = "osv";
    private static final ObjectMapper JSON = new ObjectMapper();

    private final ObservationIngestionService observations;
    private final VulnerabilityIngestionCommonSupport support;

    public OsvCorrelationProjector(ObservationIngestionService observations, VulnerabilityIngestionCommonSupport support) {
        this.observations = observations;
        this.support = support;
    }

    /** One affected range of one package, as a target sees it. */
    record Range(String ecosystem, String packageName, String introduced, String fixed, String lastAffected, String exact) { }

    /** Whether the record carries anything correlation can use; GHSA records and distributions are skipped. */
    static boolean projects(OsvVulnerability record) {
        return record.getId() != null && !record.getId().toUpperCase().startsWith("GHSA-") && !ranges(record).isEmpty();
    }

    /** The canonical ID: the {@code MAL-} ID for a malicious package, else the single CVE alias, else the OSV ID. */
    static String externalId(OsvVulnerability record) {
        String id = record.getId().trim().toUpperCase();
        if (MaliciousAdvisories.isMaliciousId(id)) {
            return id;
        }
        List<String> cves = record.getAliases() == null ? List.of()
                : record.getAliases().stream().filter(alias -> alias.matches("CVE-[0-9]{4}-[0-9]{4,}")).distinct().toList();
        return cves.size() == 1 ? cves.get(0) : id;
    }

    static List<Range> ranges(OsvVulnerability record) {
        List<Range> ranges = new ArrayList<>();
        if (record.getAffected() == null) {
            return ranges;
        }
        for (OsvAffected affected : record.getAffected()) {
            if (affected.getPackage_info() == null || affected.getPackage_info().getName() == null) {
                continue;
            }
            String ecosystem = IdentityUtil.purlTypeForOsvEcosystem(affected.getPackage_info().getEcosystem());
            if (ecosystem == null) {
                continue;
            }
            String name = IdentityUtil.advisoryPackageName(ecosystem, affected.getPackage_info().getName());
            if (name.isBlank()) {
                continue;
            }
            boolean ranged = false;
            for (OsvRange range : affected.getRanges() == null ? List.<OsvRange>of() : affected.getRanges()) {
                if ("GIT".equalsIgnoreCase(range.getType()) || range.getEvents() == null) {
                    continue;
                }
                String introduced = null;
                for (OsvEvent event : range.getEvents()) {
                    if (event.getIntroduced() != null) {
                        introduced = "0".equals(event.getIntroduced()) ? null : event.getIntroduced();
                        ranged = true;
                        // An open range stays open until a fixed or last_affected event closes it.
                        if (!closes(range.getEvents(), event)) {
                            ranges.add(new Range(ecosystem, name, introduced, null, null, null));
                        }
                    } else if (event.getFixed() != null) {
                        ranges.add(new Range(ecosystem, name, introduced, event.getFixed(), null, null));
                        introduced = null;
                    } else if (event.getLast_affected() != null) {
                        ranges.add(new Range(ecosystem, name, introduced, null, event.getLast_affected(), null));
                        introduced = null;
                    }
                }
            }
            if (!ranged && affected.getVersions() != null) {
                for (String version : affected.getVersions()) {
                    if (version != null && !version.isBlank()) {
                        ranges.add(new Range(ecosystem, name, null, null, null, version.trim()));
                    }
                }
            }
        }
        return ranges;
    }

    private static boolean closes(List<OsvEvent> events, OsvEvent introduced) {
        int index = events.indexOf(introduced);
        for (int next = index + 1; next < events.size(); next++) {
            OsvEvent event = events.get(next);
            if (event.getIntroduced() != null) {
                return false;
            }
            if (event.getFixed() != null || event.getLast_affected() != null) {
                return true;
            }
        }
        return false;
    }

    static String severity(OsvVulnerability record, String cvssSeverity) {
        if (MaliciousAdvisories.isMaliciousId(record.getId())) {
            return "CRITICAL";
        }
        if (cvssSeverity != null && !"UNKNOWN".equals(cvssSeverity)) {
            return "MODERATE".equals(cvssSeverity) ? "MEDIUM" : cvssSeverity;
        }
        String declared = record.getDatabase_specific() == null ? null : record.getDatabase_specific().getSeverity();
        if (declared == null || declared.isBlank()) {
            return "UNKNOWN";
        }
        String upper = declared.trim().toUpperCase();
        return "MODERATE".equals(upper) ? "MEDIUM" : upper;
    }

    /** Stages the observation and its targets, or a source withdrawal when OSV withdrew the record. */
    public void project(OsvVulnerability record, String rawJson, String cvssSeverity, Double cvssScore, String cvssVector) {
        if (!projects(record)) {
            return;
        }
        String osvId = record.getId().trim().toUpperCase();
        String title = support.firstNonBlank(record.getSummary(), osvId);
        var upsert = observations.upsertObservation(new ObservationUpsertRequest(
                externalId(record), SOURCE, osvId, "https://osv.dev/vulnerability/" + osvId, title,
                support.firstNonBlank(record.getDetails(), record.getSummary(), osvId),
                severity(record, cvssSeverity), cvssScore, cvssVector, null, null, null, null,
                support.toJson(references(record)), osvId, record.getPublished(), record.getModified(), rawJson));
        Vulnerability vulnerability = upsert.vulnerability();
        if (record.getWithdrawn() != null) {
            support.withdrawSource(vulnerability, SOURCE, osvId);
            return;
        }
        support.replaceTargetsForRecord(vulnerability, List.of(SOURCE), osvId);
        // One target per distinct range: the shared dedupe key ignores versions and would keep only the first.
        Set<Range> seen = new HashSet<>();
        String modified = record.getModified() == null ? null : record.getModified().toString();
        for (Range range : ranges(record)) {
            if (!seen.add(range)) {
                continue;
            }
            Map<String, String> qualifiers = new LinkedHashMap<>();
            qualifiers.put("osvId", osvId);
            qualifiers.put("malicious", String.valueOf(MaliciousAdvisories.isMaliciousId(osvId)));
            support.saveTarget(support.createTarget(
                    vulnerability, null, VulnerabilityTargetType.ADVISORY_PACKAGE,
                    IdentityUtil.coordKey(range.ecosystem(), range.packageName()), range.ecosystem(), null,
                    range.packageName(), null, describe(range, osvId),
                    range.exact(),
                    range.introduced(), range.introduced() == null ? null : Boolean.TRUE,
                    range.lastAffected(), range.lastAffected() == null ? null : Boolean.TRUE,
                    range.introduced(), range.fixed(),
                    VersionScheme.UNKNOWN, null, null, toJson(qualifiers), SOURCE, modified));
        }
    }

    private static String describe(Range range, String osvId) {
        if (range.exact() != null) return "=" + range.exact();
        StringBuilder text = new StringBuilder();
        if (range.introduced() != null) text.append(">=").append(range.introduced());
        if (range.fixed() != null) text.append(text.isEmpty() ? "" : ", ").append('<').append(range.fixed());
        if (range.lastAffected() != null) text.append(text.isEmpty() ? "" : ", ").append("<=").append(range.lastAffected());
        return text.isEmpty() ? "all versions (" + osvId + ")" : text.toString();
    }

    private static List<String> references(OsvVulnerability record) {
        if (record.getReferences() == null) return List.of();
        return record.getReferences().stream().map(reference -> reference.getUrl())
                .filter(url -> url != null && !url.isBlank()).distinct().toList();
    }

    private static String toJson(Object value) {
        try {
            return JSON.writeValueAsString(value);
        } catch (Exception failure) {
            return "{}";
        }
    }
}
