package com.prototype.vulnwatch.dto;

import java.time.Instant;
import java.util.List;

/**
 * Package advisory match rate per ecosystem, summed over the active tenants (counts only). The precision signal for
 * extending automatic finding creation beyond AI software: how often a component identified by package URL and version
 * meets an advisory package target, and how often the resulting findings are closed as false positives.
 *
 * @param tenantsMeasured active tenants whose counts are included
 * @param tenantsFailed   active tenants that could not be measured (read error or timeout); their counts are missing
 */
public record EcosystemMatchRateResponse(Instant generatedAt, int tenantsMeasured, int tenantsFailed,
                                         List<Ecosystem> ecosystems) {

    /**
     * @param identifiedComponents   active components with a package URL and a version
     * @param matchedComponents      of those, components with at least one advisory package match
     * @param applicableComponents   of those, components with at least one applicable advisory package match
     * @param componentsWithFindings of those, components with a finding on an advisory package match
     * @param findings               findings on advisory package matches (any status, any component)
     * @param falsePositiveFindings  of those, findings closed or excepted as false positives
     * @param matchRatePercent       matched / identified
     * @param falsePositiveRatePercent false positives / findings
     */
    public record Ecosystem(String ecosystem, long identifiedComponents, long matchedComponents,
                            long applicableComponents, long componentsWithFindings, long findings,
                            long falsePositiveFindings, double matchRatePercent, double falsePositiveRatePercent) {
    }
}
