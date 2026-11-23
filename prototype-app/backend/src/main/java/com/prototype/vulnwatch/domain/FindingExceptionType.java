package com.prototype.vulnwatch.domain;

/**
 * Why a finding is SUPPRESSED (Ownership Release 3, decision D2). A false positive is a SUPPRESSED finding whose type is
 * {@link #FALSE_POSITIVE}; there is no separate status. A null column reads as {@link #DEFERRED}.
 */
public enum FindingExceptionType {
    DEFERRED,
    FALSE_POSITIVE,
    ACCEPTED_RISK
}
