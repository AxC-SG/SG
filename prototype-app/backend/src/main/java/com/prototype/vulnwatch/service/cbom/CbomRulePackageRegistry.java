package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;

/**
 * Immutable, application-packaged CBOM rule packages (ADR-0001). Loads the release index, verifies
 * every package's schema and canonical digest at startup, and exposes the release-configured
 * rollout stage and deprecation/retirement dates. Tenants choose among these packages; they never
 * supply rule content.
 */
@Component
public class CbomRulePackageRegistry {

    public enum Stage { OBSERVE, CANARY, BATCHED, GENERAL }

    /** Evaluator majors this binary can execute. Major 2 classifies by algorithm identity. */
    public static final Set<Integer> SUPPORTED_EVALUATOR_MAJORS = Set.of(2);
    /** Minimum notice a pinned tenant gets between deprecation and retirement. */
    public static final Duration MINIMUM_DEPRECATION_NOTICE = Duration.ofDays(90);
    private static final Pattern SEMVER = Pattern.compile("^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)$");
    /** {@code mandatory} rules always run; {@code optional} rules run unless the tenant disables them. */
    private static final Set<String> MODES = Set.of("mandatory", "optional");

    /**
     * One packaged rule. {@code id:version:mode:severity} is digested (what the evaluator executes);
     * title, category, condition and recommendation describe the rule to tenants. A condition may
     * contain {@code {parameterName}} placeholders filled with the tenant's values.
     */
    public record Rule(String id, int version, String mode, String title, String severity, String category,
            String condition, String recommendation) {
        public Rule(String id, int version, String mode) { this(id, version, mode, null, null, null, null, null); }
        public boolean mandatory() { return "mandatory".equals(mode); }
        public boolean optional() { return "optional".equals(mode); }
    }

    private static final Set<String> SEVERITIES = Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO");

    public record Parameter(String type, int defaultValue, int min, int max) { }

    /**
     * A released package. {@code identity} is the algorithm identity table and {@code severityMatrix}
     * maps a rule ID to the severity per crypto function; both are covered by the digest.
     */
    public record RulePackage(String packageId, String version, String title, int evaluatorMajor,
            String evaluatorVersion, List<Rule> rules, Map<String, Parameter> parameters, String digest,
            Instant releasedAt, Stage stage, Instant deprecatedAt, Instant retiresAt,
            CbomAlgorithmIdentity identity, Map<String, Map<CbomCryptoFunctionClass, String>> severityMatrix,
            CbomPqcEligibility eligibility) {
        public String key() { return packageId + "@" + version; }
        public Optional<Rule> rule(String id) { return rules.stream().filter(r -> r.id().equals(id)).findFirst(); }
        /** Severity of a rule for a crypto function: the matrix entry, else the rule's own severity. */
        public String severity(String ruleId, CbomCryptoFunctionClass function) {
            Map<CbomCryptoFunctionClass, String> row = severityMatrix.get(ruleId);
            if (row != null && function != null && row.containsKey(function)) return row.get(function);
            return rule(ruleId).map(Rule::severity).orElse(null);
        }
        public boolean deprecated(Instant now) { return deprecatedAt != null && !now.isBefore(deprecatedAt); }
        public boolean retired(Instant now) { return retiresAt != null && !now.isBefore(retiresAt); }
        public Set<String> mandatoryRuleIds() {
            Set<String> ids = new LinkedHashSet<>();
            for (Rule rule : rules) if (rule.mandatory()) ids.add(rule.id());
            return ids;
        }
        /** True when every supplied parameter is declared and within this package's hard bounds. */
        public boolean accepts(Map<String, Integer> values) {
            if (values == null) return true;
            for (var entry : values.entrySet()) {
                Parameter parameter = parameters.get(entry.getKey());
                if (parameter == null || entry.getValue() == null
                        || entry.getValue() < parameter.min() || entry.getValue() > parameter.max()) return false;
            }
            return true;
        }
        public Map<String, Integer> defaults() {
            Map<String, Integer> values = new LinkedHashMap<>();
            parameters.forEach((name, parameter) -> values.put(name, parameter.defaultValue()));
            return values;
        }
    }

    private final List<RulePackage> packages;

    @org.springframework.beans.factory.annotation.Autowired
    public CbomRulePackageRegistry(ObjectMapper mapper,
            @Value("${app.cbom.rules.index:classpath:cbom-rules/index.json}") String indexLocation,
            @Value("${app.cbom.rules.rollout.stage-overrides:}") String stageOverrides) {
        this(mapper, new DefaultResourceLoader(), indexLocation, stageOverrides);
    }

    CbomRulePackageRegistry(ObjectMapper mapper, ResourceLoader loader, String indexLocation, String stageOverrides) {
        this.packages = load(mapper, loader, indexLocation, parseOverrides(stageOverrides));
    }

    public List<RulePackage> all() { return packages; }

    public Optional<RulePackage> find(String packageId, String version) {
        return packages.stream().filter(p -> p.packageId().equals(packageId) && p.version().equals(version)).findFirst();
    }

    /** Newest released version of a package regardless of stage (the rollout target). */
    public Optional<RulePackage> newest(String packageId) {
        return packages.stream().filter(p -> p.packageId().equals(packageId)).max(VERSION_ORDER);
    }

    /** The original baseline version of a package: what an unreconciled tenant was assessed with. */
    public Optional<RulePackage> oldest(String packageId) {
        return packages.stream().filter(p -> p.packageId().equals(packageId)).min(VERSION_ORDER);
    }

    /** Newest GENERAL-stage version: the effective default for a tenant the rollout has not reached. */
    public Optional<RulePackage> generalDefault(String packageId, Instant now) {
        return packages.stream().filter(p -> p.packageId().equals(packageId))
                .filter(p -> p.stage() == Stage.GENERAL && !p.retired(now)).max(VERSION_ORDER);
    }

    public static final Comparator<RulePackage> VERSION_ORDER = Comparator.comparing(RulePackage::version, CbomRulePackageRegistry::compareVersions);

    public static int compareVersions(String left, String right) {
        String[] a = left.split("\\."), b = right.split("\\.");
        for (int i = 0; i < 3; i++) {
            int cmp = Integer.compare(Integer.parseInt(a[i]), Integer.parseInt(b[i]));
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    /**
     * Canonical digest of what the evaluator executes: one {@code id:version:mode:severity} line per
     * rule, then one line per severity-matrix cell and per identity-table row, each sorted.
     */
    public static String digest(List<Rule> rules, Map<String, Map<CbomCryptoFunctionClass, String>> severityMatrix,
            CbomAlgorithmIdentity identity) {
        return sha256(digestLines(rules, severityMatrix, identity));
    }

    /**
     * Digest format 2 also covers the evaluator version, the parameter sets and refinements of the identity table, and
     * profile eligibility. Format 1 stays as it was, so the pinned digests of released packages still verify.
     */
    static String digest(List<Rule> rules, Map<String, Map<CbomCryptoFunctionClass, String>> severityMatrix,
            CbomAlgorithmIdentity identity, CbomPqcEligibility eligibility, String evaluatorVersion) {
        List<String> lines = digestLines(rules, severityMatrix, identity);
        lines.add("format|2");
        lines.add("evaluator|" + evaluatorVersion);
        List<String> details = new ArrayList<>();
        for (CbomAlgorithmIdentity.Entry entry : identity.entries()) {
            if (!entry.refines().isEmpty()) details.add("refines|" + entry.family() + "|" + sorted(entry.refines()));
            entry.parameterSets().forEach((set, aliases) -> details.add("set|" + entry.family() + "|" + set + "|" + sorted(aliases)));
        }
        details.sort(null);
        lines.addAll(details);
        lines.addAll(eligibility.digestLines());
        return sha256(lines);
    }

    private static List<String> digestLines(List<Rule> rules, Map<String, Map<CbomCryptoFunctionClass, String>> severityMatrix,
            CbomAlgorithmIdentity identity) {
        List<String> lines = new ArrayList<>();
        for (Rule rule : rules) lines.add(rule.id() + ":" + rule.version() + ":" + rule.mode() + ":" + rule.severity());
        List<String> matrix = new ArrayList<>();
        severityMatrix.forEach((ruleId, row) -> row.forEach((function, severity) ->
                matrix.add("severity|" + ruleId + "|" + function + "|" + severity)));
        matrix.sort(null);
        lines.addAll(matrix);
        List<String> table = new ArrayList<>();
        for (CbomAlgorithmIdentity.Entry e : identity.entries()) {
            List<String> oidSizes = new ArrayList<>();
            e.oidSizes().forEach((oid, size) -> oidSizes.add(oid + "=" + size));
            oidSizes.sort(null);
            table.add("identity|" + e.family() + "|" + e.quantumClass() + "|" + e.function() + "|" + e.sizeRule()
                    + "|" + e.defaultSize() + "|" + sorted(e.algorithmFamilies()) + "|" + sorted(e.oids())
                    + "|" + sorted(e.names()) + "|" + oidSizes);
        }
        table.sort(null);
        lines.addAll(table);
        return lines;
    }

    private static String sha256(List<String> lines) {
        try {
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(String.join("\n", lines).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static List<String> sorted(List<String> values) {
        List<String> copy = new ArrayList<>(values);
        copy.sort(null);
        return copy;
    }

    private static Map<String, Stage> parseOverrides(String value) {
        Map<String, Stage> overrides = new LinkedHashMap<>();
        if (value == null || value.isBlank()) return overrides;
        for (String part : value.split(",")) {
            String[] pair = part.trim().split("=");
            if (pair.length != 2) throw new IllegalStateException("Invalid CBOM rollout stage override: " + part);
            overrides.put(pair[0].trim(), Stage.valueOf(pair[1].trim().toUpperCase(Locale.ROOT)));
        }
        return overrides;
    }

    private static List<RulePackage> load(ObjectMapper mapper, ResourceLoader loader, String indexLocation, Map<String, Stage> overrides) {
        JsonNode index = read(mapper, loader, indexLocation);
        String base = indexLocation.substring(0, indexLocation.lastIndexOf('/') + 1);
        List<RulePackage> loaded = new ArrayList<>();
        Set<String> keys = new LinkedHashSet<>();
        for (JsonNode entry : required(index, "packages", indexLocation)) {
            String packageId = text(entry, "packageId", indexLocation);
            String version = text(entry, "version", indexLocation);
            String where = packageId + "@" + version;
            if (!SEMVER.matcher(version).matches()) throw invalid(where, "version is not semantic MAJOR.MINOR.PATCH");
            if (!keys.add(where)) throw invalid(where, "duplicate package version");
            JsonNode body = read(mapper, loader, base + text(entry, "resource", where));
            if (!packageId.equals(text(body, "packageId", where)) || !version.equals(text(body, "version", where))) {
                throw invalid(where, "package file identity does not match the release index");
            }
            int major = required(body, "evaluatorMajor", where).asInt();
            if (!SUPPORTED_EVALUATOR_MAJORS.contains(major)) throw invalid(where, "unsupported evaluator major " + major);
            List<Rule> rules = new ArrayList<>();
            Set<String> ruleIds = new LinkedHashSet<>();
            for (JsonNode rule : required(body, "rules", where)) {
                String id = text(rule, "id", where);
                String mode = text(rule, "mode", where);
                if (!MODES.contains(mode)) throw invalid(where, "rule " + id + " has unsupported mode " + mode);
                if (!ruleIds.add(id)) throw invalid(where, "duplicate rule " + id);
                String severity = text(rule, "severity", where);
                if (!SEVERITIES.contains(severity)) throw invalid(where, "rule " + id + " has unsupported severity " + severity);
                JsonNode tags = rule.path("tags");
                rules.add(new Rule(id, required(rule, "version", where).asInt(), mode, optional(rule, "title"), severity,
                        tags.isArray() && tags.size() > 0 ? tags.get(0).asText() : null, optional(rule, "condition"),
                        optional(rule, "recommendation")));
            }
            if (rules.isEmpty()) throw invalid(where, "package declares no rules");
            Map<String, Parameter> parameters = new LinkedHashMap<>();
            required(body, "parameters", where).fields().forEachRemaining(field -> {
                JsonNode p = field.getValue();
                Parameter parameter = new Parameter(text(p, "type", where), required(p, "default", where).asInt(),
                        required(p, "min", where).asInt(), required(p, "max", where).asInt());
                if (!"integer".equals(parameter.type()) || parameter.min() > parameter.defaultValue()
                        || parameter.defaultValue() > parameter.max()) {
                    throw invalid(where, "parameter " + field.getKey() + " has an invalid schema or default");
                }
                parameters.put(field.getKey(), parameter);
            });
            Map<String, Map<CbomCryptoFunctionClass, String>> matrix = severityMatrix(body, ruleIds, where);
            CbomAlgorithmIdentity identity = identities(required(body, "identities", where),
                    text(body, "evaluatorVersion", where), where);
            int digestFormat = body.path("digestFormat").asInt(1);
            if (digestFormat != 1 && digestFormat != 2) throw invalid(where, "unsupported digestFormat " + digestFormat);
            CbomPqcEligibility eligibility = eligibility(body.path("eligibility"), identity, where);
            if (digestFormat == 1 && eligibility.defined()) throw invalid(where, "eligibility requires digestFormat 2");
            String evaluatorVersion = text(body, "evaluatorVersion", where);
            String digest = digestFormat == 1 ? digest(rules, matrix, identity)
                    : digest(rules, matrix, identity, eligibility, evaluatorVersion);
            if (!digest.equals(text(entry, "digest", where))) {
                throw invalid(where, "digest mismatch: packaged content changed after release (computed " + digest + ")");
            }
            Instant deprecatedAt = instant(entry, "deprecatedAt");
            Instant retiresAt = instant(entry, "retiresAt");
            if (retiresAt != null && (deprecatedAt == null || retiresAt.isBefore(deprecatedAt.plus(MINIMUM_DEPRECATION_NOTICE)))) {
                throw invalid(where, "retirement requires deprecation at least 90 days earlier");
            }
            Stage stage = overrides.getOrDefault(where, Stage.valueOf(text(entry, "rolloutStage", where)));
            loaded.add(new RulePackage(packageId, version, text(body, "title", where), major,
                    evaluatorVersion, List.copyOf(rules), Map.copyOf(parameters), digest,
                    instant(entry, "releasedAt"), stage, deprecatedAt, retiresAt, identity, matrix, eligibility));
        }
        for (String key : overrides.keySet()) {
            if (!keys.contains(key)) throw new IllegalStateException("CBOM rollout stage override names an unknown package: " + key);
        }
        if (loaded.isEmpty()) throw new IllegalStateException("No CBOM rule packages are packaged");
        loaded.sort(Comparator.comparing(RulePackage::packageId).thenComparing(VERSION_ORDER));
        return List.copyOf(loaded);
    }

    private static Map<String, Map<CbomCryptoFunctionClass, String>> severityMatrix(JsonNode body, Set<String> ruleIds, String where) {
        Map<String, Map<CbomCryptoFunctionClass, String>> matrix = new LinkedHashMap<>();
        JsonNode node = body.path("severityMatrix");
        if (node.isMissingNode() || node.isNull()) return Map.of();
        node.fields().forEachRemaining(row -> {
            if (!ruleIds.contains(row.getKey())) throw invalid(where, "severity matrix names unknown rule " + row.getKey());
            Map<CbomCryptoFunctionClass, String> cells = new LinkedHashMap<>();
            row.getValue().fields().forEachRemaining(cell -> {
                CbomCryptoFunctionClass function;
                try { function = CbomCryptoFunctionClass.valueOf(cell.getKey()); }
                catch (IllegalArgumentException e) { throw invalid(where, "severity matrix has unknown function " + cell.getKey()); }
                if (!SEVERITIES.contains(cell.getValue().asText())) throw invalid(where, "severity matrix has unsupported severity " + cell.getValue().asText());
                cells.put(function, cell.getValue().asText());
            });
            matrix.put(row.getKey(), Map.copyOf(cells));
        });
        return Map.copyOf(matrix);
    }

    private static CbomAlgorithmIdentity identities(JsonNode node, String evaluatorVersion, String where) {
        if (!node.isArray()) throw invalid(where, "identities must be an array");
        List<CbomAlgorithmIdentity.Entry> entries = new ArrayList<>();
        for (JsonNode e : node) {
            String family = text(e, "family", where);
            try {
                Map<String, Integer> oidSizes = new LinkedHashMap<>();
                e.path("oidSizes").fields().forEachRemaining(f -> oidSizes.put(f.getKey(), f.getValue().asInt()));
                Map<String, List<String>> parameterSets = new LinkedHashMap<>();
                JsonNode sets = e.path("parameterSets");
                sets.fieldNames().forEachRemaining(name -> parameterSets.put(name, strings(sets, name)));
                JsonNode sizeRule = e.get("sizeRule");
                JsonNode defaultSize = e.get("defaultSize");
                entries.add(new CbomAlgorithmIdentity.Entry(family,
                        com.prototype.vulnwatch.domain.CbomQuantumClass.valueOf(text(e, "class", where)),
                        CbomCryptoFunctionClass.valueOf(text(e, "function", where)),
                        sizeRule == null || sizeRule.isNull() ? null : CbomAlgorithmIdentity.SizeRule.valueOf(sizeRule.asText()),
                        defaultSize == null || defaultSize.isNull() ? null : defaultSize.asInt(),
                        strings(e, "algorithmFamilies"), strings(e, "oids"), strings(e, "names"), oidSizes,
                        strings(e, "refines"), parameterSets));
            } catch (IllegalArgumentException invalidValue) {
                throw invalid(where, "identity " + family + " has an unsupported class, function or size rule");
            }
        }
        try {
            return new CbomAlgorithmIdentity(entries, atLeast(evaluatorVersion, 1), atLeast(evaluatorVersion, 2));
        } catch (IllegalStateException duplicate) {
            throw invalid(where, duplicate.getMessage());
        }
    }

    /**
     * Evaluator 2.1 cross-checks declared fields and 2.2 reads protocol details; a package keeps the behaviour of the
     * evaluator it was released for.
     */
    private static boolean atLeast(String evaluatorVersion, int minor) {
        String[] parts = evaluatorVersion.split("\\.");
        try {
            return parts.length > 1 && (Integer.parseInt(parts[0]) > 2 || (Integer.parseInt(parts[0]) == 2 && Integer.parseInt(parts[1]) >= minor));
        } catch (NumberFormatException notNumeric) {
            return false;
        }
    }

    private static CbomPqcEligibility eligibility(JsonNode node, CbomAlgorithmIdentity identity, String where) {
        if (node.isMissingNode() || node.isNull()) return CbomPqcEligibility.NONE;
        Map<String, Set<String>> known = new LinkedHashMap<>();
        for (CbomAlgorithmIdentity.Entry entry : identity.entries()) {
            known.computeIfAbsent(entry.family(), family -> new LinkedHashSet<>()).addAll(entry.parameterSets().keySet());
        }
        Map<String, CbomPqcEligibility.Profile> profiles = new LinkedHashMap<>();
        required(node, "profiles", where).fields().forEachRemaining(field -> {
            JsonNode profile = field.getValue();
            List<CbomPqcEligibility.Accepted> accepted = new ArrayList<>();
            for (JsonNode rule : required(profile, "accepted", where)) {
                String family = text(rule, "family", where);
                List<String> sets = strings(rule, "parameterSets");
                // A misspelt family or set would silently accept nothing.
                if (sets.isEmpty() || !known.getOrDefault(family, Set.of()).containsAll(sets)) {
                    throw invalid(where, "eligibility for " + field.getKey() + " names an unknown family or parameter set: " + family);
                }
                accepted.add(new CbomPqcEligibility.Accepted(family, sets, optional(rule, "condition")));
            }
            Map<String, String> reasons = new LinkedHashMap<>();
            profile.path("reasons").fields().forEachRemaining(reason -> {
                if (!known.containsKey(reason.getKey())) throw invalid(where, "eligibility reason names unknown family " + reason.getKey());
                reasons.put(reason.getKey(), reason.getValue().asText());
            });
            profiles.put(field.getKey(), new CbomPqcEligibility.Profile(field.getKey(), text(profile, "name", where),
                    text(profile, "authority", where), accepted, reasons));
        });
        String defaultProfile = text(node, "defaultProfile", where);
        if (!profiles.containsKey(defaultProfile)) throw invalid(where, "eligibility default profile is not defined");
        return new CbomPqcEligibility(defaultProfile, profiles);
    }

    private static List<String> strings(JsonNode node, String field) {
        List<String> values = new ArrayList<>();
        for (JsonNode value : node.path(field)) values.add(value.asText());
        return values;
    }

    private static JsonNode read(ObjectMapper mapper, ResourceLoader loader, String location) {
        try (InputStream in = loader.getResource(location).getInputStream()) {
            return mapper.readTree(in);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read CBOM rule package resource " + location, e);
        }
    }

    private static JsonNode required(JsonNode node, String field, String where) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) throw invalid(where, "missing " + field);
        return value;
    }

    private static String text(JsonNode node, String field, String where) {
        String value = required(node, field, where).asText();
        if (value.isBlank()) throw invalid(where, "blank " + field);
        return value;
    }

    private static String optional(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() || value.asText().isBlank() ? null : value.asText();
    }

    private static Instant instant(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : Instant.parse(value.asText());
    }

    private static IllegalStateException invalid(String where, String reason) {
        return new IllegalStateException("Invalid CBOM rule package " + where + ": " + reason);
    }
}
