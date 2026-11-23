package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.BomWorkflowStatus;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.FindingStatus;
import java.util.Collection;
import java.util.List;

/**
 * BOM workflow's FALSE_POSITIVE and ACCEPTED_RISK are derived from the linked findings' exception type (Ownership
 * Release 3, B7). Nothing writes those two {@link BomWorkflowStatus} values any more; they remain in the enum only so
 * rows stored before this change still load, and are legacy.
 */
final class BomWorkflowExceptionStatus {
    private BomWorkflowExceptionStatus() {
    }

    /**
     * The exception status when every finding is a SUPPRESSED false positive or accepted risk (an accepted risk wins a
     * mix of the two), else null so the caller keeps its own status.
     */
    static BomWorkflowStatus fromFindings(Collection<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return null;
        }
        boolean acceptedRisk = false;
        for (Finding finding : findings) {
            FindingExceptionType type = finding.getStatus() == FindingStatus.SUPPRESSED ? finding.getExceptionType() : null;
            if (type == FindingExceptionType.ACCEPTED_RISK) {
                acceptedRisk = true;
            } else if (type != FindingExceptionType.FALSE_POSITIVE) {
                return null;
            }
        }
        return acceptedRisk ? BomWorkflowStatus.ACCEPTED_RISK : BomWorkflowStatus.FALSE_POSITIVE;
    }

    /**
     * The status a reader shows for a stored workflow: a currently excepted linked finding decides FALSE_POSITIVE or
     * ACCEPTED_RISK. A stored legacy value is ignored once the finding is no longer excepted (reopened, resolved or
     * gone), so a stale row never keeps saying "false positive".
     */
    static BomWorkflowStatus effective(BomWorkflowStatus stored, Finding linked) {
        BomWorkflowStatus excepted = linked == null ? null : fromFindings(List.of(linked));
        if (excepted != null) {
            return excepted;
        }
        if (stored != BomWorkflowStatus.FALSE_POSITIVE && stored != BomWorkflowStatus.ACCEPTED_RISK) {
            return stored;
        }
        if (linked == null) {
            return BomWorkflowStatus.UNDER_INVESTIGATION;
        }
        return linked.getStatus() == FindingStatus.OPEN ? BomWorkflowStatus.REMEDIATION_OPEN : BomWorkflowStatus.RESOLVED;
    }
}
