package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.Vulnerability;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The attributes a Findings Score rule can test, for any finding kind. Each part is optional: a finding without a
 * vulnerability, asset or component simply has none of that part's attributes, and an absent attribute matches no
 * rule (unknown is never guessed). {@link #OPTIONS} is the catalogue of every rule option.
 */
public final class FindingRiskAttributes {

    /** Every option a rule may name ({@code TABLE.column}); configurations naming anything else are rejected. */
    public static final Set<String> OPTIONS = Collections.unmodifiableSet(new java.util.LinkedHashSet<>(List.of(
            "VULNERABILITY.severity", "VULNERABILITY.cvssScore", "VULNERABILITY.epssScore", "VULNERABILITY.isInKev",
            "VULNERABILITY.attackVector", "VULNERABILITY.attackComplexity", "VULNERABILITY.privilegesRequired",
            "VULNERABILITY.userInteraction", "VULNERABILITY.scope", "VULNERABILITY.vulnStatus",
            "ASSET.businessCriticality", "ASSET.environment", "ASSET.assetType", "ASSET.status", "ASSET.owner",
            "ASSET.region", "ASSET.cloudProvider", "ASSET.internetFacing",
            "SOFTWARE.name", "SOFTWARE.version", "SOFTWARE.language", "SOFTWARE.packageType", "SOFTWARE.isEol",
            "SOFTWARE.purl", "SOFTWARE.vendor", "SOFTWARE.aiSoftwareClass", "SOFTWARE.malicious",
            "AI_CONTEXT.internetReachable", "AI_CONTEXT.publicAccessConfigured", "AI_CONTEXT.secretAccess",
            "AI_CONTEXT.sensitiveData", "AI_CONTEXT.externalFacingAgent", "AI_CONTEXT.autonomousExecution",
            "AI_CONTEXT.privilegedIdentity", "AI_CONTEXT.onValidatedExposurePath", "AI_CONTEXT.exposurePathSeverity",
            "FINDING.kind", "FINDING.ruleSeverity", "FINDING.framework")));

    private final Map<String, Object> values;

    private FindingRiskAttributes(Map<String, Object> values) {
        this.values = Collections.unmodifiableMap(values);
    }

    public static Builder builder() {
        return new Builder();
    }

    public Object get(String option) {
        return values.get(option);
    }

    public Map<String, Object> asMap() {
        return values;
    }

    /**
     * AI context of the AI artifact(s) a finding is linked to. {@code null} is unknown (no accepted, current fact);
     * {@code true}/{@code false} come from accepted facts.
     */
    public record AiContext(Boolean internetReachable, Boolean publicAccessConfigured, Boolean secretAccess,
                            Boolean sensitiveData, Boolean externalFacingAgent, Boolean autonomousExecution,
                            Boolean privilegedIdentity, Boolean onValidatedExposurePath, String exposurePathSeverity) {
        public static final AiContext NONE = new AiContext(null, null, null, null, null, null, null, null, null);
    }

    public static final class Builder {
        private final Map<String, Object> values = new LinkedHashMap<>();
        private AiContext aiContext;

        private Builder() {
        }

        /** Vulnerability attributes; the severity override (when set) replaces the advisory severity. */
        public Builder vulnerability(Vulnerability vuln, String severityOverride) {
            if (vuln == null) return this;
            String severity = severityOverride != null ? severityOverride : vuln.getSeverity();
            put("VULNERABILITY.severity", severity);
            put("VULNERABILITY.cvssScore", vuln.getCvssScore());
            put("VULNERABILITY.epssScore", vuln.getEpssScore());
            put("VULNERABILITY.isInKev", vuln.isInKev());
            put("VULNERABILITY.attackVector", vuln.getAttackVector());
            put("VULNERABILITY.attackComplexity", vuln.getAttackComplexity());
            put("VULNERABILITY.privilegesRequired", vuln.getPrivilegesRequired());
            put("VULNERABILITY.userInteraction", vuln.getUserInteraction());
            put("VULNERABILITY.scope", vuln.getScope());
            put("VULNERABILITY.vulnStatus", vuln.getVulnStatus());
            put("SOFTWARE.malicious", MaliciousAdvisories.isMalicious(vuln));
            return this;
        }

        /** Asset attributes. The free-text CMDB owner label is not used: {@link #resolvedOwnerTeam} sets the owner. */
        public Builder asset(Asset asset) {
            if (asset == null) return this;
            put("ASSET.businessCriticality",
                    asset.getBusinessCriticality() != null ? asset.getBusinessCriticality().name() : null);
            put("ASSET.environment", asset.getEnvironment());
            put("ASSET.assetType", asset.getType() != null ? asset.getType().name() : null);
            put("ASSET.status", asset.getState() != null ? asset.getState().name() : null);
            put("ASSET.region", asset.getCloudRegion());
            put("ASSET.cloudProvider", asset.getCloudProvider());
            return this;
        }

        /** The effective (resolved) owner team's name, from the ownership model. */
        public Builder resolvedOwnerTeam(String teamName) {
            put("ASSET.owner", teamName);
            return this;
        }

        public Builder component(InventoryComponent comp) {
            if (comp == null) return this;
            put("SOFTWARE.name", comp.getPackageName());
            put("SOFTWARE.version", comp.getVersion());
            put("SOFTWARE.language", comp.getEcosystem());
            put("SOFTWARE.packageType", comp.getEcosystem());
            put("SOFTWARE.isEol", comp.getIsEol());
            put("SOFTWARE.purl", comp.getPurl());
            String purlVendor = vendorFromPurl(comp.getPurl());
            put("SOFTWARE.vendor", purlVendor != null ? purlVendor : comp.getEcosystem());
            AiSoftwareCatalog.AiSoftwareClass aiClass = AiSoftwareCatalog.classify(comp);
            put("SOFTWARE.aiSoftwareClass", aiClass == null ? null : aiClass.name());
            return this;
        }

        public Builder findingKind(String kind) {
            put("FINDING.kind", kind);
            return this;
        }

        /** AI Grid policy or exposure rule severity. */
        public Builder ruleSeverity(String severity) {
            put("FINDING.ruleSeverity", severity);
            return this;
        }

        /** Framework identifiers the finding's policy maps to (for example {@code OWASP-LLM-TOP-10}). */
        public Builder frameworks(Collection<String> frameworks) {
            if (frameworks != null && !frameworks.isEmpty()) put("FINDING.framework", List.copyOf(frameworks));
            return this;
        }

        public Builder aiContext(AiContext context) {
            this.aiContext = context;
            return this;
        }

        public FindingRiskAttributes build() {
            Map<String, Object> result = new LinkedHashMap<>(values);
            if (aiContext != null) {
                putInto(result, "AI_CONTEXT.internetReachable", aiContext.internetReachable());
                putInto(result, "AI_CONTEXT.publicAccessConfigured", aiContext.publicAccessConfigured());
                putInto(result, "AI_CONTEXT.secretAccess", aiContext.secretAccess());
                putInto(result, "AI_CONTEXT.sensitiveData", aiContext.sensitiveData());
                putInto(result, "AI_CONTEXT.externalFacingAgent", aiContext.externalFacingAgent());
                putInto(result, "AI_CONTEXT.autonomousExecution", aiContext.autonomousExecution());
                putInto(result, "AI_CONTEXT.privilegedIdentity", aiContext.privilegedIdentity());
                putInto(result, "AI_CONTEXT.onValidatedExposurePath", aiContext.onValidatedExposurePath());
                putInto(result, "AI_CONTEXT.exposurePathSeverity", aiContext.exposurePathSeverity());
                // Until host exposure is captured by cloud discovery, an asset is internet-facing only through AI
                // context: true when it is reachable or publicly accessible, false only when both are known false.
                Boolean reachable = aiContext.internetReachable();
                Boolean publicAccess = aiContext.publicAccessConfigured();
                if (Boolean.TRUE.equals(reachable) || Boolean.TRUE.equals(publicAccess)) {
                    result.put("ASSET.internetFacing", true);
                } else if (Boolean.FALSE.equals(reachable) && Boolean.FALSE.equals(publicAccess)) {
                    result.put("ASSET.internetFacing", false);
                }
            }
            return new FindingRiskAttributes(result);
        }

        private void put(String key, Object value) {
            putInto(values, key, value);
        }

        private static void putInto(Map<String, Object> target, String key, Object value) {
            if (value == null || (value instanceof String text && text.isBlank())) {
                target.remove(key);
            } else {
                target.put(key, value);
            }
        }

        private static String vendorFromPurl(String purl) {
            if (purl == null || purl.isBlank()) return null;
            String withoutScheme = purl.startsWith("pkg:") ? purl.substring(4) : purl;
            int firstSlash = withoutScheme.indexOf('/');
            if (firstSlash < 0) return null;
            String afterType = withoutScheme.substring(firstSlash + 1);
            int secondSlash = afterType.indexOf('/');
            return secondSlash < 0 ? null : afterType.substring(0, secondSlash);
        }
    }
}
