package com.prototype.vulnwatch.domain;

public enum CbomFindingStatus {
    OPEN,
    ACCEPTED,
    RESOLVED,
    /** The tenant switched the rule off; the risk was neither fixed nor checked again. */
    RULE_OFF
}
