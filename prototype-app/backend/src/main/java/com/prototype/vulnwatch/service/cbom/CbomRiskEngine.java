package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import com.prototype.vulnwatch.domain.CbomRiskClass;
import com.prototype.vulnwatch.domain.CbomRiskFinding;
import com.prototype.vulnwatch.domain.CbomRiskSeverity;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Evaluates the effective rule package against one component. Every rule reads the component's
 * classification ({@link CbomQuantumClassifier}) and algorithm identity, never raw primitive
 * strings. Severity, title and recommendation come from the package; a rule the package does not
 * contain, or a rule the tenant switched off, does not run.
 */
@Service
public class CbomRiskEngine {

    /** Tenant-tunable thresholds from the effective rule package. */
    public record RuleParameters(int minimumRsaBits, int certificateExpiryWarningDays) {
        public static RuleParameters from(Map<String, Integer> values) {
            if (values == null) return DEFAULTS;
            return new RuleParameters(values.getOrDefault("minimumRsaBits", DEFAULTS.minimumRsaBits()),
                    values.getOrDefault("certificateExpiryWarningDays", DEFAULTS.certificateExpiryWarningDays()));
        }
    }

    public static final RuleParameters DEFAULTS = new RuleParameters(2048, 90);

    /**
     * What one evaluation runs with: the tenant's parameters, the effective package, the rules it switched off, the PQC
     * profile it selected and what each framework says about symmetric algorithms.
     */
    public record RuleContext(RuleParameters parameters, CbomRulePackageRegistry.RulePackage rulePackage,
            Set<String> disabledRuleIds, String profileId, CbomFrameworkResults frameworks) {
        public RuleContext {
            parameters = parameters == null ? DEFAULTS : parameters;
            disabledRuleIds = disabledRuleIds == null ? Set.of() : Set.copyOf(disabledRuleIds);
            frameworks = frameworks == null ? CbomFrameworkResults.NONE : frameworks;
        }

        /** The package's default profile, without framework answers for symmetric algorithms. */
        public RuleContext(RuleParameters parameters, CbomRulePackageRegistry.RulePackage rulePackage, Set<String> disabledRuleIds) {
            this(parameters, rulePackage, disabledRuleIds, null, null);
        }

        public boolean runs(String ruleId) {
            return rulePackage.rule(ruleId).isPresent() && !disabledRuleIds.contains(ruleId);
        }

        public CbomAlgorithmIdentity identity() { return rulePackage.identity(); }
    }

    /** The classification stored on the component and the findings the rules raised. */
    public record Evaluation(CbomQuantumClassifier.Result classification, List<CbomRiskFinding> findings) { }

    private static final Set<String> LEGACY_TLS_VERSIONS = Set.of("1", "10", "11", "tls1", "tls10", "tls11",
            "tlsv1", "tlsv10", "tlsv11");
    private static final Set<String> SECRET_MATERIAL = Set.of("private-key", "secret-key", "shared-secret", "password",
            "credential", "token", "key");

    private static volatile RuleContext baseline;

    private final ObjectMapper objectMapper;

    public CbomRiskEngine(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    /** The packaged baseline with default parameters, for contexts without a tenant rule configuration. */
    public static RuleContext baseline() {
        RuleContext value = baseline;
        if (value == null) {
            var registry = new CbomRulePackageRegistry(new ObjectMapper(), "classpath:cbom-rules/index.json");
            value = new RuleContext(DEFAULTS, registry.live(CbomRulePackageService.PACKAGE_ID), Set.of());
            baseline = value;
        }
        return value;
    }

    public Evaluation evaluate(CbomComponent component, RuleContext context) {
        return evaluate(component, CbomComponentGraph.EMPTY, context);
    }

    public Evaluation evaluate(CbomComponent component, CbomComponentGraph graph, RuleContext context) {
        CbomQuantumClassifier.Result result = CbomQuantumClassifier.classify(component, graph, context.identity());
        List<CbomRiskFinding> findings = new ArrayList<>();
        Rules rules = new Rules(component, context, findings);
        if (component.getAssetType() != null) {
            switch (component.getAssetType()) {
                // An algorithm a library merely offers is not a use, so there is nothing to replace; readiness reports the gap.
                case ALGORITHM -> {
                    if (!graph.offeredOnly(component.getId())) {
                        algorithmRules(rules, component, result, context, graph.hybridPart(component.getId()));
                    }
                }
                case CERTIFICATE -> certificateRules(rules, component, graph, context);
                case PROTOCOL -> protocolRules(rules, component, result);
                case RELATED_CRYPTO_MATERIAL -> materialRules(rules, component, result, context.parameters());
                case LIBRARY -> { }
            }
        }
        return new Evaluation(result, findings);
    }

    private void algorithmRules(Rules rules, CbomComponent component, CbomQuantumClassifier.Result result, RuleContext context,
            boolean hybridPart) {
        CbomAlgorithmIdentity.Identity identity = result.identity();
        if (identity == null) return;
        if (identity.baseClass() == CbomQuantumClass.CLASSICALLY_WEAK) {
            rules.add("CBOM-WEAK-ALGORITHM", CbomRiskClass.WEAK_ALGORITHM, null,
                    identity.family() + " is broken or deprecated and is not suitable for cryptographic use.",
                    "algorithm", identity.family());
        }
        weakKey(rules, identity, context.parameters());
        // The classical half of a hybrid is protected by the post-quantum half; the hybrid itself is what is used.
        if (identity.baseClass() == CbomQuantumClass.QUANTUM_VULNERABLE && !hybridPart) {
            rules.add("CBOM-QUANTUM-VULNERABLE", CbomRiskClass.QUANTUM_VULNERABLE, result.function(),
                    identity.family() + " (" + functionLabel(result.function()) + ") is classical public-key cryptography that a "
                            + "cryptographically relevant quantum computer can break.",
                    "algorithm", identity.family() + "|" + result.function());
        }
        if (!hybridPart) notAcceptedByProfile(rules, component, result, context);
    }

    /**
     * An algorithm the selected profile rules out. One the CBOM describes too loosely to decide is an evidence gap, not a
     * finding, and weak or quantum-vulnerable algorithms have rules of their own.
     */
    private void notAcceptedByProfile(Rules rules, CbomComponent component, CbomQuantumClassifier.Result result, RuleContext context) {
        CbomAlgorithmIdentity.Identity identity = result.identity();
        CbomPqcEligibility eligibility = context.rulePackage().eligibility();
        if (!eligibility.defined()) return;
        String reason = null;
        if (result.quantumClass() == CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC) {
            // A profile without a list of its own (Custom) follows the default profile here too.
            CbomPqcEligibility.Profile profile = eligibility.profile(context.profileId());
            CbomFrameworkResults.Answer answer = context.frameworks().symmetric(profile.id(), identity.family(), component.getName(),
                    component.getParameterSetIdentifier(), identity.keySize());
            if (answer.result() == CbomFrameworkResults.Result.NOT_ACCEPTED) {
                reason = "not accepted by the " + profile.name() + " profile: " + answer.reason();
            }
        } else {
            CbomPqcEligibility.Decision decision = eligibility.decide(context.profileId(), identity);
            if (decision.verdict() == CbomPqcEligibility.Verdict.EXCLUDED) reason = decision.reason();
        }
        if (reason == null) return;
        // The evidence names the algorithm and not the profile, so a finding stays the same one under another profile.
        rules.add("CBOM-PROFILE-NOT-ACCEPTED", CbomRiskClass.NOT_ACCEPTED_BY_PROFILE, result.function(),
                component.getName() + " is " + reason + ".", "algorithm",
                identity.family() + (identity.variant() == null ? "" : "|" + identity.variant()));
    }

    /** Key length checks against the tenant minimum (RSA, DSA, DH) and the fixed floors (curves, symmetric). */
    private void weakKey(Rules rules, CbomAlgorithmIdentity.Identity identity, RuleParameters p) {
        CbomAlgorithmIdentity.SizeRule sizeRule = identity.entry().sizeRule();
        if (sizeRule == null) return;
        switch (sizeRule) {
            case FACTORING -> {
                if (identity.keySize() != null && identity.keySize() < p.minimumRsaBits()) {
                    rules.add("CBOM-WEAK-KEY", CbomRiskClass.KEY_MANAGEMENT, null,
                            identity.family() + " keys of " + identity.keySize() + " bits are below the minimum of "
                                    + p.minimumRsaBits() + " bits.", "keySize", identity.family() + "-" + identity.keySize());
                }
            }
            case CURVE -> {
                Integer bits = CbomAlgorithmIdentity.curveBits(identity.curve());
                if (bits != null && bits < CbomQuantumClassifier.CURVE_FLOOR_BITS) {
                    rules.add("CBOM-WEAK-KEY", CbomRiskClass.KEY_MANAGEMENT, null,
                            identity.family() + " on " + identity.curve() + " uses a " + bits + "-bit curve, below "
                                    + CbomQuantumClassifier.CURVE_FLOOR_BITS + " bits.", "curve", identity.curve());
                }
            }
            case SYMMETRIC -> {
                if (identity.keySize() != null && identity.keySize() < CbomQuantumClassifier.SYMMETRIC_FLOOR_BITS) {
                    rules.add("CBOM-WEAK-KEY", CbomRiskClass.KEY_MANAGEMENT, null,
                            identity.family() + " keys of " + identity.keySize() + " bits are below "
                                    + CbomQuantumClassifier.SYMMETRIC_FLOOR_BITS + " bits.", "keySize",
                            identity.family() + "-" + identity.keySize());
                }
            }
        }
    }

    private void certificateRules(Rules rules, CbomComponent component, CbomComponentGraph graph, RuleContext context) {
        LocalDate notAfter = component.getNotAfter();
        if (notAfter != null) {
            LocalDate today = LocalDate.now();
            int warningDays = context.parameters().certificateExpiryWarningDays();
            if (notAfter.isBefore(today)) {
                rules.add("CBOM-CERT-EXPIRED", CbomRiskClass.CERT_EXPIRY, null,
                        "The certificate's notValidAfter date (" + notAfter + ") is in the past.", "notValidAfter", notAfter);
            } else if (!notAfter.isAfter(today.plusDays(warningDays))) {
                rules.add("CBOM-CERT-EXPIRING", CbomRiskClass.CERT_EXPIRY, null,
                        "The certificate expires on " + notAfter + ", within " + warningDays + " days.", "notValidAfter", notAfter);
            }
        }
        for (CbomComponentGraph.Edge edge : graph.edges(component.getId())) {
            if (!CbomRelationshipExtractor.USES_ALGORITHM.equals(edge.type())) continue;
            CbomComponent signature = graph.component(edge.target());
            if (signature == null) continue;
            CbomQuantumClassifier.Result r = CbomQuantumClassifier.classifyOwn(signature, context.identity());
            if (r.quantumClass() == CbomQuantumClass.CLASSICALLY_WEAK) {
                rules.add("CBOM-CERT-WEAK-SIGNATURE", CbomRiskClass.WEAK_ALGORITHM, null,
                        "The certificate is signed with " + signature.getName() + ": " + r.reason() + ".",
                        "signatureAlgorithmRef", signature.getName());
            }
        }
    }

    private void protocolRules(Rules rules, CbomComponent component, CbomQuantumClassifier.Result result) {
        String type = norm(component.getComponentType());
        String version = norm(component.getProtocolVersion()).replaceAll("[\\s._-]", "");
        boolean ssl = type.equals("ssl") || version.startsWith("ssl");
        boolean legacyTls = (type.isEmpty() || type.equals("tls") || type.equals("dtls")) && LEGACY_TLS_VERSIONS.contains(version);
        if (ssl || legacyTls) {
            rules.add("CBOM-DEPRECATED-PROTOCOL", CbomRiskClass.DEPRECATED_PROTOCOL, null,
                    (ssl ? "SSL" : "TLS " + component.getProtocolVersion()) + " is no longer safe for production use.",
                    "version", component.getProtocolVersion());
        }
        for (String suite : result.weakCipherSuites()) {
            rules.add("CBOM-DEPRECATED-PROTOCOL", CbomRiskClass.DEPRECATED_PROTOCOL, null,
                    "The protocol allows the weak cipher suite or algorithm " + suite + ".", "cipherSuite", suite);
        }
        if (result.transitional()) {
            rules.add("CBOM-PQC-TRANSITION", CbomRiskClass.QUANTUM_VULNERABLE, null, result.reason() + ".",
                    "keyExchange", result.reason());
        }
    }

    private void materialRules(Rules rules, CbomComponent component, CbomQuantumClassifier.Result result, RuleParameters p) {
        String type = norm(component.getComponentType());
        String state = norm(component.getState());
        if (state.equals("compromised")) {
            rules.add("CBOM-MATERIAL-COMPROMISED", CbomRiskClass.CREDENTIAL_EXPOSURE, null,
                    "The CBOM declares this " + (type.isEmpty() ? "material" : type) + " with state compromised.",
                    "state", component.getState());
        }
        if (component.getNotAfter() != null && component.getNotAfter().isBefore(LocalDate.now())) {
            rules.add("CBOM-MATERIAL-EXPIRED", CbomRiskClass.MISSING_ROTATION, null,
                    "The material's expirationDate (" + component.getNotAfter() + ") is in the past.",
                    "expirationDate", component.getNotAfter());
        }
        if (SECRET_MATERIAL.contains(type) && norm(component.getStorageLocation()).startsWith("env")) {
            rules.add("CBOM-SECRET-ENV-STORAGE", CbomRiskClass.STORAGE_RISK, null,
                    "Environment variables can leak through logs, process dumps, and platform metadata.",
                    "storageLocation", component.getStorageLocation());
        }
        if (SECRET_MATERIAL.contains(type) && isBlank(component.getUsedIn())) {
            rules.add("CBOM-MISSING-USAGE", CbomRiskClass.MISSING_ROTATION, null,
                    "The CBOM does not identify where this material is used.", "usedIn", "");
        }
        // Key material declares its own size; its algorithm comes from algorithmRef.
        if (result.identity() != null && component.getKeySize() != null) {
            CbomAlgorithmIdentity.Identity identity = result.identity();
            weakKey(rules, new CbomAlgorithmIdentity.Identity(identity.entry(), identity.matchedBy(), identity.matchedValue(),
                    component.getKeySize(), identity.parameterSet(), identity.curve(), identity.variant()), p);
        }
    }

    /** Collects findings for the rules the context runs, filling title, severity and recommendation from the package. */
    private final class Rules {
        private final CbomComponent component;
        private final RuleContext context;
        private final List<CbomRiskFinding> out;

        Rules(CbomComponent component, RuleContext context, List<CbomRiskFinding> out) {
            this.component = component;
            this.context = context;
            this.out = out;
        }

        void add(String ruleId, CbomRiskClass riskClass, CbomCryptoFunctionClass function, String detail,
                String evidenceField, Object evidenceValue) {
            if (!context.runs(ruleId)) return;
            CbomRulePackageRegistry.Rule rule = context.rulePackage().rule(ruleId).orElseThrow();
            CbomRiskFinding finding = new CbomRiskFinding();
            finding.setTenant(component.getTenant());
            finding.setComponent(component);
            finding.setRuleId(ruleId);
            finding.setRuleVersion(String.valueOf(rule.version()));
            finding.setRiskClass(riskClass);
            finding.setSeverity(CbomRiskSeverity.valueOf(context.rulePackage().severity(ruleId, function)));
            finding.setTitle(fill(rule.title(), context.parameters()));
            finding.setDetail(detail);
            finding.setEvidence(writeEvidence(evidenceField, evidenceValue));
            finding.setRecommendation(fill(rule.recommendation(), context.parameters()));
            finding.setFindingFingerprint(fingerprint(ruleId, component.getComponentFingerprint(), evidenceField,
                    String.valueOf(evidenceValue)));
            for (CbomRiskFinding existing : out) {
                if (existing.getFindingFingerprint().equals(finding.getFindingFingerprint())) return;
            }
            out.add(finding);
        }
    }

    static String fill(String template, RuleParameters p) {
        if (template == null) return null;
        return template.replace("{minimumRsaBits}", String.valueOf(p.minimumRsaBits()))
                .replace("{certificateExpiryWarningDays}", String.valueOf(p.certificateExpiryWarningDays()));
    }

    private static String functionLabel(CbomCryptoFunctionClass function) {
        return function == null ? "unknown use" : function.name().toLowerCase(Locale.ROOT).replace('_', ' ');
    }

    private String writeEvidence(String field, Object value) {
        try {
            return objectMapper.writeValueAsString(Map.of("field", field, "value", value == null ? "" : String.valueOf(value)));
        } catch (Exception e) {
            return "{\"field\":\"" + field + "\"}";
        }
    }

    private static String fingerprint(String... parts) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(String.join("|", parts).getBytes(StandardCharsets.UTF_8));
            return "sha256:" + HexFormat.of().formatHex(hash);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String norm(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /** True for asset types the classifier decides; libraries are left to the catalog. */
    public static boolean classified(CbomAssetType type) {
        return type != null && type != CbomAssetType.LIBRARY;
    }
}
