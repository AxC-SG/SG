package com.prototype.vulnwatch.service;

import java.util.List;

/**
 * A finding's Risk (0–10) and the rules that set it, as evaluated from the tenant's Findings Score configuration.
 *
 * @param score   min(10, sum of matched points), raised to the highest matched floor
 * @param reasons the matched rules, strongest first
 */
public record FindingRisk(double score, List<Reason> reasons) {

    public static final FindingRisk NONE = new FindingRisk(0.0, List.of());

    public FindingRisk {
        reasons = reasons == null ? List.of() : List.copyOf(reasons);
    }

    /**
     * One matched rule.
     *
     * @param option   the rule option ({@code TABLE.column})
     * @param operator the matched condition's operator
     * @param value    the matched condition's value
     * @param actual   the finding's value for the option
     * @param points   points added (0 for a floor-only rule)
     * @param floor    the floor the rule sets, or {@code null}
     */
    public record Reason(String option, String operator, String value, Object actual, double points, Double floor) {}
}
