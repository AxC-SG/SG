package com.prototype.vulnwatch.service;

import static com.prototype.vulnwatch.service.CampaignOutcomeClassifier.classify;
import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.service.CampaignOutcomeClassifier.Outcome;
import java.util.EnumMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Phase 0B §4.8: every closed reason, rule order and the open-member rules. */
class CampaignOutcomeClassifierTest {

    private static final Map<FindingCloseReason, Outcome> CLOSED = new EnumMap<>(FindingCloseReason.class);

    static {
        CLOSED.put(FindingCloseReason.MANUAL_FIXED, Outcome.REMEDIATED);
        CLOSED.put(FindingCloseReason.VERIFIED_REMEDIATION, Outcome.REMEDIATED);
        CLOSED.put(FindingCloseReason.AUTO_NOT_OBSERVED, Outcome.REMEDIATED);
        CLOSED.put(FindingCloseReason.AUTO_COMPONENT_REMOVED, Outcome.REMEDIATED);
        CLOSED.put(FindingCloseReason.SUPERSEDED_BY_REPLACEMENT, Outcome.REMEDIATED);
        CLOSED.put(FindingCloseReason.MANUAL_FALSE_POSITIVE, Outcome.FALSE_POSITIVE);
        CLOSED.put(FindingCloseReason.MANUAL_ACCEPTED_RISK, Outcome.ACCEPTED_RISK);
        CLOSED.put(FindingCloseReason.AUTO_SUPPRESSED_BY_RULE, Outcome.SUPPRESSED);
        CLOSED.put(FindingCloseReason.AUTO_ASSET_RETIRED, Outcome.CLOSED_OTHER);
        CLOSED.put(FindingCloseReason.AUTO_DUPLICATE, Outcome.CLOSED_OTHER);
        CLOSED.put(FindingCloseReason.AUTO_SOURCE_DISABLED, Outcome.CLOSED_OTHER);
        CLOSED.put(FindingCloseReason.AUTO_POLICY_NOT_OWNER_FACING, Outcome.CLOSED_OTHER);
        CLOSED.put(FindingCloseReason.AUTO_POLICY_PLATFORM_DEPRECATED, Outcome.CLOSED_OTHER);
        CLOSED.put(FindingCloseReason.AUTO_POLICY_TENANT_DISABLED, Outcome.CLOSED_OTHER);
        CLOSED.put(FindingCloseReason.AUTO_POLICY_VERSION_SUPERSEDED, Outcome.CLOSED_OTHER);
        CLOSED.put(FindingCloseReason.AUTO_RECLASSIFIED_NOT_SOFTWARE, Outcome.CLOSED_OTHER);
    }

    @Test
    void everyCloseReasonHasOneOutcomeAndOnlyFixesCountAsRemediated() {
        assertThat(CLOSED.keySet()).containsExactlyInAnyOrder(FindingCloseReason.values());
        for (FindingCloseReason reason : FindingCloseReason.values()) {
            for (String status : new String[] { "RESOLVED", "AUTO_CLOSED" }) {
                assertThat(classify(status, reason.name(), null, false, false)).as(status + "/" + reason).isEqualTo(CLOSED.get(reason));
                // An exception or a reopen event never changes a closed finding's outcome.
                assertThat(classify(status, reason.name(), null, true, true)).as(status + "/" + reason).isEqualTo(CLOSED.get(reason));
            }
        }
    }

    @Test
    void suppressedWinsAndClosedWithoutAReasonIsClosedOther() {
        assertThat(classify("SUPPRESSED", null, null, true, true)).isEqualTo(Outcome.SUPPRESSED);
        assertThat(classify("SUPPRESSED", "MANUAL_FIXED", null, false, false)).isEqualTo(Outcome.SUPPRESSED);
        assertThat(classify("RESOLVED", null, null, false, false)).isEqualTo(Outcome.CLOSED_OTHER);
    }

    @Test
    void openMembersAreExceptedThenReopenedThenOpen() {
        assertThat(classify("OPEN", null, null, true, true)).isEqualTo(Outcome.CAMPAIGN_EXCEPTED);
        assertThat(classify("OPEN", null, null, false, true)).isEqualTo(Outcome.REOPENED);
        assertThat(classify("OPEN", null, null, false, false)).isEqualTo(Outcome.OPEN);
        // A stale closed reason on an open finding does not classify it as closed.
        assertThat(classify("OPEN", "MANUAL_FIXED", null, false, false)).isEqualTo(Outcome.OPEN);
    }

    @Test
    void suppressedFalsePositiveIsFalsePositive() {
        assertThat(classify("SUPPRESSED", null, FindingExceptionType.FALSE_POSITIVE.name(), false, false)).isEqualTo(Outcome.FALSE_POSITIVE);
        assertThat(classify("SUPPRESSED", null, FindingExceptionType.FALSE_POSITIVE.name(), true, true)).isEqualTo(Outcome.FALSE_POSITIVE);
    }

    @Test
    void suppressedAcceptedRiskIsAcceptedRisk() {
        assertThat(classify("SUPPRESSED", null, FindingExceptionType.ACCEPTED_RISK.name(), false, false)).isEqualTo(Outcome.ACCEPTED_RISK);
    }

    @Test
    void nullTypeIsSuppressed() {
        assertThat(classify("SUPPRESSED", null, null, false, false)).isEqualTo(Outcome.SUPPRESSED);
        assertThat(classify("SUPPRESSED", null, FindingExceptionType.DEFERRED.name(), false, false)).isEqualTo(Outcome.SUPPRESSED);
    }

    @Test
    void exceptionTypeOnlyClassifiesSuppressedFindings() {
        // The type never overrides a closed reason or an open member (the database check keeps the type off those rows anyway).
        assertThat(classify("OPEN", null, FindingExceptionType.FALSE_POSITIVE.name(), false, false)).isEqualTo(Outcome.OPEN);
        assertThat(classify("RESOLVED", "MANUAL_FIXED", FindingExceptionType.FALSE_POSITIVE.name(), false, false)).isEqualTo(Outcome.REMEDIATED);
    }
}
