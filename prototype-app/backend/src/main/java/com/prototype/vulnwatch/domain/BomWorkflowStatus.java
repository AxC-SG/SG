package com.prototype.vulnwatch.domain;

/**
 * BOM component workflow state. ACCEPTED_RISK and FALSE_POSITIVE are legacy: nothing writes them, and readers derive
 * them from the linked finding's {@code exceptionType} instead (Ownership Release 3, B7). The values stay so rows
 * stored before that change still load.
 */
public enum BomWorkflowStatus {
    DISCOVERED,
    CORRELATED,
    UNDER_INVESTIGATION,
    PATCH_AVAILABLE,
    REMEDIATION_OPEN,
    RESOLVED,
    /** Legacy; see the type doc. */
    ACCEPTED_RISK,
    /** Legacy; see the type doc. */
    FALSE_POSITIVE
}
