package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import org.junit.jupiter.api.Test;

class FindingRiskReasonsTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void summarisesStoredReasonsForTicketBodies() throws Exception {
        List<FindingRisk.Reason> reasons = List.of(
                new FindingRisk.Reason("VULNERABILITY.severity", "is", "HIGH", "HIGH", 3.0, null),
                new FindingRisk.Reason("VULNERABILITY.isInKev", "=", "true", true, 3.0, null),
                new FindingRisk.Reason("ASSET.internetFacing", "=", "true", true, 2.0, null),
                new FindingRisk.Reason("AI_CONTEXT.secretAccess", "=", "true", true, 1.5, null));
        // Round trip through the stored jsonb form.
        List<FindingRisk.Reason> stored = FindingRiskReasons.parse(objectMapper, objectMapper.writeValueAsString(reasons));

        assertThat(FindingRiskReasons.summary(9.5, stored)).isEqualTo(
                "Risk 9.5: Severity HIGH +3, In CISA KEV +3, Internet-facing +2, Secret access +1.5");
    }

    @Test
    void describesComparisonsFloorsAndListValues() {
        assertThat(FindingRiskReasons.describe(
                new FindingRisk.Reason("VULNERABILITY.epssScore", ">=", "0.5", 0.71, 2.0, null)))
                .isEqualTo("EPSS ≥ 0.5 +2");
        assertThat(FindingRiskReasons.describe(
                new FindingRisk.Reason("SOFTWARE.malicious", "=", "true", true, 0.0, 10.0)))
                .isEqualTo("Malicious package (at least 10)");
        assertThat(FindingRiskReasons.describe(
                new FindingRisk.Reason("FINDING.framework", "is", "OWASP-LLM-TOP-10",
                        List.of("OWASP-LLM-TOP-10", "NIST-AI-RMF"), 1.0, null)))
                .isEqualTo("Framework OWASP-LLM-TOP-10/NIST-AI-RMF +1");
    }

    @Test
    void emptyOrUnreadableReasonsReadAsNone() {
        assertThat(FindingRiskReasons.parse(objectMapper, null)).isEmpty();
        assertThat(FindingRiskReasons.parse(objectMapper, "not json")).isEmpty();
        assertThat(FindingRiskReasons.summary(0.0, List.of())).isEqualTo("Risk 0.0: no rule matched");
    }

    @Test
    void everyScoringOptionHasALabel() {
        assertThat(FindingRiskReasons.LABELS.keySet()).containsExactlyInAnyOrderElementsOf(FindingRiskAttributes.OPTIONS);
    }
}
