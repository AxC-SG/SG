package com.prototype.vulnwatch.service.vulningestion;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability;
import com.prototype.vulnwatch.domain.VulnerabilityTargetType;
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
        var cves = record.getAliases() == null ? List.<String>of() : record.getAliases().stream()
                .filter(id -> id.matches("CVE-[0-9]{4}-[0-9]{4,}")).distinct().toList();
        String externalId = record.getId().matches("CVE-[0-9]{4}-[0-9]{4,}") ? record.getId()
                : cves.size() == 1 ? cves.get(0) : record.getId();
        var raw = mapper.valueToTree(record);
        if (source.equals("ghsa")) {
            var object = (com.fasterxml.jackson.databind.node.ObjectNode) raw;
            var identifiers = object.putArray("identifiers");
            for (String cve : cves) identifiers.addObject().put("type", "CVE").put("value", cve);
            if (cves.size() == 1) object.put("cve_id", cves.get(0));
            object.put("source_format", "OSV");
        }
        String severity = record.getDatabase_specific() == null ? "UNKNOWN" : record.getDatabase_specific().getSeverity();
        if ("MODERATE".equalsIgnoreCase(severity)) severity = "MEDIUM";
        var cvss = OsvCvss.score(record.getSeverity());
        if (cvss != null) severity = support.severityFromCvss(cvss.value());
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
        if (record.getAffected() == null) return;
        for (var affected : record.getAffected()) {
            var pkg = affected.getPackage_info();
            if (pkg == null || pkg.getName() == null || pkg.getEcosystem() == null) continue;
            String ecosystem = switch (pkg.getEcosystem()) {
                case "Go" -> "gomod";
                case "crates.io" -> "cargo";
                default -> pkg.getEcosystem().toLowerCase(Locale.ROOT);
            };
            String name = pkg.getName();
            for (var interval : OsvAffectedRanges.intervals(affected)) {
                support.saveTargetWithDedupe(dedupe, support.createTarget(vulnerability, null,
                        VulnerabilityTargetType.ADVISORY_PACKAGE, IdentityUtil.coordKey(ecosystem, name),
                        ecosystem, null, name, null, record.getId(), interval.exact(), interval.start(),
                        interval.start() == null ? null : true, interval.end(), interval.endInclusive(),
                        null, null, interval.scheme(), null, null,
                        mapper.writeValueAsString(java.util.Map.of("osvId", record.getId(), "ecosystem", pkg.getEcosystem())),
                        source, record.getModified().toString()));
            }
        }
    }
}
