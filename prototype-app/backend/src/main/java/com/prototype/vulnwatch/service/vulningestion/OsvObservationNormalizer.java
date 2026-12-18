package com.prototype.vulnwatch.service.vulningestion;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability;
import com.prototype.vulnwatch.domain.VulnerabilityTargetType;
import com.prototype.vulnwatch.service.MaliciousAdvisories;
import com.prototype.vulnwatch.service.ObservationIngestionService;
import com.prototype.vulnwatch.service.VulnerabilityIntelligenceService;
import com.prototype.vulnwatch.util.IdentityUtil;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Service;

@Service
public class OsvObservationNormalizer {
    private final ObservationIngestionService observations;
    private final VulnerabilityIngestionCommonSupport support;
    private final ObjectMapper mapper;

    public OsvObservationNormalizer(ObservationIngestionService observations,
            VulnerabilityIngestionCommonSupport support, ObjectMapper mapper) {
        this.observations = observations;
        this.support = support;
        this.mapper = mapper;
    }

    /** Retain ambiguous multi-CVE records under their OSV identity rather than assigning every range to every CVE. */
    public void stage(OsvVulnerability record) throws com.fasterxml.jackson.core.JsonProcessingException {
        stage(record, "osv");
    }

    public void stage(OsvVulnerability record, String source) throws com.fasterxml.jackson.core.JsonProcessingException {
        if (!java.util.Set.of("osv", "ghsa").contains(source)) throw new IllegalArgumentException("Unsupported archive origin");
        if (source.equals("ghsa") && !record.getId().startsWith("GHSA-")) throw new IllegalArgumentException("GitHub record ID required");
        // The GHSA feed owns GitHub advisories that OSV republishes. Records outside package ecosystems
        // (Linux distributions) are kept as observations but get no package targets: nothing could match them.
        if (!stages(record, source)) return;
        String recordId = record.getId().trim();
        var cves = record.getAliases() == null ? List.<String>of() : record.getAliases().stream()
                .filter(id -> id.matches("CVE-[0-9]{4}-[0-9]{4,}")).distinct().toList();
        String externalId = externalId(record);
        var raw = mapper.valueToTree(record);
        if (source.equals("ghsa")) {
            var object = (com.fasterxml.jackson.databind.node.ObjectNode) raw;
            var identifiers = object.putArray("identifiers");
            for (String cve : cves) identifiers.addObject().put("type", "CVE").put("value", cve);
            if (cves.size() == 1) object.put("cve_id", cves.get(0));
            object.put("source_format", "OSV");
        }
        boolean malicious = MaliciousAdvisories.isMaliciousId(recordId);
        String severity = record.getDatabase_specific() == null ? "UNKNOWN" : record.getDatabase_specific().getSeverity();
        if ("MODERATE".equalsIgnoreCase(severity)) severity = "MEDIUM";
        var cvss = OsvCvss.score(record.getSeverity());
        if (cvss != null) severity = support.severityFromCvss(cvss.value());
        if (malicious) severity = "CRITICAL";
        var result = observations.upsertObservation(new VulnerabilityIntelligenceService.ObservationUpsertRequest(
                externalId, source, record.getId(), (source.equals("ghsa") ? "https://github.com/advisories/" : "https://osv.dev/vulnerability/") + record.getId(),
                record.getSummary(), record.getDetails(), severity,
                cvss == null ? null : cvss.value(), cvss == null ? null : cvss.vector(), null, null, null, null, mapper.writeValueAsString(record.getReferences()), source.equals("ghsa") ? record.getId() : null,
                record.getPublished(), record.getModified(), mapper.writeValueAsString(raw)));
        var vulnerability = result.vulnerability();
        if (record.getWithdrawn() != null) {
            support.withdrawSource(vulnerability, source, record.getId());
            return;
        }
        support.replaceTargetsForRecord(vulnerability, List.of(source), record.getId());
        var dedupe = new HashSet<String>();
        String modified = record.getModified() == null ? null : record.getModified().toString();
        for (var affected : record.getAffected() == null ? List.<com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected>of() : record.getAffected()) {
            var pkg = affected.getPackage_info();
            String ecosystem = pkg == null ? null : IdentityUtil.purlTypeForOsvEcosystem(pkg.getEcosystem());
            if (ecosystem == null || pkg.getName() == null) continue;
            // Keyed like a component's package URL: Go as golang, Maven group:artifact, PyPI names per PEP 503.
            String name = IdentityUtil.advisoryPackageName(ecosystem, pkg.getName());
            if (name.isBlank()) continue;
            for (var interval : OsvAffectedRanges.intervals(affected)) {
                support.saveTargetWithDedupe(dedupe, support.createTarget(vulnerability, null,
                        VulnerabilityTargetType.ADVISORY_PACKAGE, IdentityUtil.coordKey(ecosystem, name),
                        ecosystem, null, name, null, record.getId(), interval.exact(), interval.start(),
                        interval.start() == null ? null : true, interval.end(), interval.endInclusive(),
                        null, null, interval.scheme(), null, null,
                        mapper.writeValueAsString(java.util.Map.of("osvId", record.getId(), "ecosystem", pkg.getEcosystem(),
                                "malicious", String.valueOf(malicious))),
                        source, modified));
            }
        }
    }

    /** Whether the record is staged: every GHSA archive record, and every OSV record except the GitHub advisories the GHSA feed owns. */
    static boolean stages(OsvVulnerability record, String source) {
        if (record.getId() == null) return false;
        return source.equals("ghsa") || !record.getId().trim().toUpperCase(Locale.ROOT).startsWith("GHSA-");
    }

    /** The canonical ID: the {@code MAL-} ID for a malicious package, a CVE record's own ID, else a single CVE alias, else the record ID. */
    static String externalId(OsvVulnerability record) {
        String id = record.getId().trim();
        if (MaliciousAdvisories.isMaliciousId(id)) return id.toUpperCase(Locale.ROOT);
        if (id.matches("CVE-[0-9]{4}-[0-9]{4,}")) return id;
        var cves = record.getAliases() == null ? List.<String>of() : record.getAliases().stream()
                .filter(alias -> alias.matches("CVE-[0-9]{4}-[0-9]{4,}")).distinct().toList();
        return cves.size() == 1 ? cves.get(0) : id;
    }
}
