package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Reads a finding's stored Risk reasons ({@code findings.risk_reasons}) and writes them as text for ticket bodies:
 * "Risk 9.5: Severity HIGH +3, In CISA KEV +3, Internet-reachable +2". The labels match the Findings Score editor.
 */
public final class FindingRiskReasons {

    private static final TypeReference<List<FindingRisk.Reason>> REASONS = new TypeReference<>() {};

    /** Human labels for the options, as the Findings Score editor names them. */
    static final Map<String, String> LABELS = Map.ofEntries(
            Map.entry("VULNERABILITY.severity", "Severity"),
            Map.entry("VULNERABILITY.cvssScore", "CVSS"),
            Map.entry("VULNERABILITY.epssScore", "EPSS"),
            Map.entry("VULNERABILITY.isInKev", "In CISA KEV"),
            Map.entry("VULNERABILITY.attackVector", "Attack vector"),
            Map.entry("VULNERABILITY.attackComplexity", "Attack complexity"),
            Map.entry("VULNERABILITY.privilegesRequired", "Privileges required"),
            Map.entry("VULNERABILITY.userInteraction", "User interaction"),
            Map.entry("VULNERABILITY.scope", "Scope"),
            Map.entry("VULNERABILITY.vulnStatus", "Vulnerability status"),
            Map.entry("ASSET.businessCriticality", "Business criticality"),
            Map.entry("ASSET.environment", "Environment"),
            Map.entry("ASSET.assetType", "Asset type"),
            Map.entry("ASSET.status", "Asset status"),
            Map.entry("ASSET.owner", "Owner team"),
            Map.entry("ASSET.region", "Region"),
            Map.entry("ASSET.cloudProvider", "Cloud provider"),
            Map.entry("ASSET.internetFacing", "Internet-facing"),
            Map.entry("SOFTWARE.name", "Software"),
            Map.entry("SOFTWARE.version", "Version"),
            Map.entry("SOFTWARE.language", "Language"),
            Map.entry("SOFTWARE.packageType", "Package type"),
            Map.entry("SOFTWARE.isEol", "End-of-life software"),
            Map.entry("SOFTWARE.purl", "Package URL"),
            Map.entry("SOFTWARE.vendor", "Vendor"),
            Map.entry("SOFTWARE.aiSoftwareClass", "AI software"),
            Map.entry("SOFTWARE.malicious", "Malicious package"),
            Map.entry("AI_CONTEXT.internetReachable", "Internet-reachable"),
            Map.entry("AI_CONTEXT.publicAccessConfigured", "Public access configured"),
            Map.entry("AI_CONTEXT.secretAccess", "Secret access"),
            Map.entry("AI_CONTEXT.sensitiveData", "Sensitive data"),
            Map.entry("AI_CONTEXT.externalFacingAgent", "External-facing agent"),
            Map.entry("AI_CONTEXT.autonomousExecution", "Autonomous execution"),
            Map.entry("AI_CONTEXT.privilegedIdentity", "Privileged identity"),
            Map.entry("AI_CONTEXT.onValidatedExposurePath", "On a validated exposure path"),
            Map.entry("AI_CONTEXT.exposurePathSeverity", "Exposure path severity"),
            Map.entry("FINDING.kind", "Finding kind"),
            Map.entry("FINDING.ruleSeverity", "AI rule severity"),
            Map.entry("FINDING.framework", "Framework"));

    private FindingRiskReasons() {
    }

    /** The stored reasons; an empty list when none are stored or the JSON cannot be read. */
    public static List<FindingRisk.Reason> parse(ObjectMapper objectMapper, String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            List<FindingRisk.Reason> reasons = objectMapper.readValue(json, REASONS);
            return reasons == null ? List.of() : reasons;
        } catch (Exception e) {
            return List.of();
        }
    }

    /** "Risk 9.5: Severity HIGH +3, In CISA KEV +3"; "Risk 0.0: no rule matched" when nothing matched. */
    public static String summary(double score, List<FindingRisk.Reason> reasons) {
        String head = "Risk " + String.format(Locale.ROOT, "%.1f", score);
        if (reasons == null || reasons.isEmpty()) return head + ": no rule matched";
        return head + ": " + reasons.stream().map(FindingRiskReasons::describe).collect(Collectors.joining(", "));
    }

    /** One reason: its label, the matched value when it is not a plain yes, and its points or floor. */
    static String describe(FindingRisk.Reason reason) {
        StringBuilder text = new StringBuilder(LABELS.getOrDefault(reason.option(), reason.option()));
        String value = value(reason);
        if (value != null) text.append(' ').append(value);
        if (reason.points() > 0) text.append(" +").append(number(reason.points()));
        if (reason.floor() != null) text.append(" (at least ").append(number(reason.floor())).append(')');
        return text.toString();
    }

    private static String value(FindingRisk.Reason reason) {
        Object actual = reason.actual();
        if (actual instanceof Boolean flag) return flag ? null : "no";
        if (actual instanceof String text && "true".equalsIgnoreCase(text)) return null;
        String operator = reason.operator() == null ? "" : reason.operator();
        boolean comparison = operator.startsWith(">") || operator.startsWith("<");
        if (comparison) return operator.replace(">=", "≥").replace("<=", "≤") + " " + reason.value();
        if (actual instanceof Collection<?> values) {
            return values.stream().map(String::valueOf).collect(Collectors.joining("/"));
        }
        return actual == null ? reason.value() : String.valueOf(actual);
    }

    private static String number(double value) {
        return value == Math.rint(value) ? String.valueOf((long) value) : String.valueOf(value);
    }
}
