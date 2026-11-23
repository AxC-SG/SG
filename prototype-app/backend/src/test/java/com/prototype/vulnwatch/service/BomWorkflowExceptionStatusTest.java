package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.BomWorkflowStatus;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.FindingStatus;
import java.util.List;
import org.junit.jupiter.api.Test;

class BomWorkflowExceptionStatusTest {

    @Test
    void bomWorkflowFalsePositiveComesFromFindingExceptionType() {
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(suppressed(FindingExceptionType.FALSE_POSITIVE))))
                .isEqualTo(BomWorkflowStatus.FALSE_POSITIVE);
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(
                suppressed(FindingExceptionType.FALSE_POSITIVE), suppressed(FindingExceptionType.FALSE_POSITIVE))))
                .isEqualTo(BomWorkflowStatus.FALSE_POSITIVE);
    }

    @Test
    void acceptedRiskComesFromFindingExceptionTypeAndWinsAMixOfExceptions() {
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(suppressed(FindingExceptionType.ACCEPTED_RISK))))
                .isEqualTo(BomWorkflowStatus.ACCEPTED_RISK);
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(
                suppressed(FindingExceptionType.FALSE_POSITIVE), suppressed(FindingExceptionType.ACCEPTED_RISK))))
                .isEqualTo(BomWorkflowStatus.ACCEPTED_RISK);
    }

    @Test
    void anythingElseKeepsTheCallersStatus() {
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of())).isNull();
        assertThat(BomWorkflowExceptionStatus.fromFindings(null)).isNull();
        // A deferral, an open finding, a typeless legacy row or a closed false positive is not an exception verdict.
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(suppressed(FindingExceptionType.DEFERRED)))).isNull();
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(suppressed(null)))).isNull();
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(finding(FindingStatus.OPEN, null)))).isNull();
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(
                suppressed(FindingExceptionType.FALSE_POSITIVE), finding(FindingStatus.OPEN, null)))).isNull();
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(finding(FindingStatus.RESOLVED, FindingExceptionType.FALSE_POSITIVE))))
                .isNull();
    }

    @Test
    void effectiveStatusIgnoresAStoredLegacyValueOnceTheFindingIsNoLongerExcepted() {
        Finding reopened = finding(FindingStatus.OPEN, null);
        assertThat(BomWorkflowExceptionStatus.effective(BomWorkflowStatus.FALSE_POSITIVE, reopened)).isEqualTo(BomWorkflowStatus.REMEDIATION_OPEN);
        assertThat(BomWorkflowExceptionStatus.effective(BomWorkflowStatus.ACCEPTED_RISK, finding(FindingStatus.RESOLVED, null)))
                .isEqualTo(BomWorkflowStatus.RESOLVED);
        assertThat(BomWorkflowExceptionStatus.effective(BomWorkflowStatus.FALSE_POSITIVE, null)).isEqualTo(BomWorkflowStatus.UNDER_INVESTIGATION);
        assertThat(BomWorkflowExceptionStatus.effective(BomWorkflowStatus.REMEDIATION_OPEN, reopened)).isEqualTo(BomWorkflowStatus.REMEDIATION_OPEN);
        assertThat(BomWorkflowExceptionStatus.effective(BomWorkflowStatus.REMEDIATION_OPEN, suppressed(FindingExceptionType.FALSE_POSITIVE)))
                .isEqualTo(BomWorkflowStatus.FALSE_POSITIVE);
    }

    private static Finding suppressed(FindingExceptionType type) {
        return finding(FindingStatus.SUPPRESSED, type);
    }

    private static Finding finding(FindingStatus status, FindingExceptionType type) {
        Finding finding = new Finding();
        finding.setStatus(status);
        finding.setExceptionType(type);
        return finding;
    }
}
