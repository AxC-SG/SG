package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.service.FindingRiskContext;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.Vulnerability;
import java.time.Instant;
import java.util.Set;

/** A real {@link FindingRiskService} whose context resolves only the finding's own parts (no database). */
public final class TestFindingRisk {

    private TestFindingRisk() {
    }

    public static FindingRiskService create() {
        ObjectMapper mapper = new ObjectMapper();
        FindingRiskContext partsOnly = new FindingRiskContext(null, mapper) {
            @Override
            public Resolved resolve(Finding finding, Vulnerability vulnerability, Instant asOf) {
                FindingRiskAttributes.Builder builder = FindingRiskAttributes.builder()
                        .vulnerability(vulnerability, finding.getSeverityOverride())
                        .asset(finding.getAsset())
                        .component(finding.getComponent())
                        .findingKind(finding.getFindingKind());
                if (vulnerability == null) builder.ruleSeverity(finding.getSeverityOverride());
                return new Resolved(builder.build(), Set.of(), null);
            }
        };
        return new FindingRiskService(new FindingsScoreService(mapper), partsOnly, new FindingSlaService(), mapper);
    }
}
