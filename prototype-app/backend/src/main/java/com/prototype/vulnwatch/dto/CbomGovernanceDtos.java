package com.prototype.vulnwatch.dto;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class CbomGovernanceDtos {
    private CbomGovernanceDtos() {}
    public record RuleConfiguration(String packageId, Map<String,Integer> parameters, long version, String updatedBy,
                                    String effectiveVersion, List<PackageVersion> versions, List<SelectionHistory> history,
                                    List<PackageRule> rules, List<String> disabledRuleIds) {}
    /**
     * A rule in the effective package; condition and recommendation carry this workspace's thresholds. {@code enabled} is
     * the workspace's own switch; a {@code paused} rule does not run for anyone until the platform resumes it.
     * {@code frameworks} says what a match means for each supported framework.
     */
    public record PackageRule(String id, int version, String mode, String title, String severity, String category,
                              String condition, String recommendation, long openFindings, boolean enabled,
                              boolean paused,
                              List<com.prototype.vulnwatch.service.cbom.CbomFrameworkResults.RuleFramework> frameworks) {}
    /** A released version and what it changed; the newest one runs for every workspace. */
    public record PackageVersion(String version, java.time.Instant releasedAt, String releaseNotes) {}
    public record SelectionHistory(UUID id, String action, String fromVersion, String toVersion,
                                   String actor, String reason, String impactJson, java.time.Instant createdAt) {}
    /** {@code disabledRuleIds} lists the rules that are switched off; null keeps the current switches. */
    public record RuleConfigurationRequest(Map<String,Integer> parameters, List<String> disabledRuleIds, String reason) {}
    public record RuleImpactPreview(int activeComponents, int projectedWeakKeyFindings,
                                    int projectedExpiringCertificateFindings, List<String> safetyBounds,
                                    Map<String, List<Integer>> changedParameters,
                                    int currentWeakKeyFindings, int currentExpiringCertificateFindings,
                                    List<String> rulesTurnedOff, List<String> rulesTurnedOn, long findingsToDefer) {}
    public record GateRequest(UUID assessmentRunId, Set<String> failOnSeverities,
                              BigDecimal minimumCompleteness) {}
    public record GateResult(String outcome, UUID assessmentRunId, List<String> reasons,
                             String rulePackageDigest, String artifactChecksum) {}
}
