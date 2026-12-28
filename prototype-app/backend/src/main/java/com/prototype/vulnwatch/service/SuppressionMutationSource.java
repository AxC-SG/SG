package com.prototype.vulnwatch.service;

public enum SuppressionMutationSource {
    DIRECT_TENANT_ADMIN,
    APPROVED_REQUEST,
    AUTOMATED_RULE,
    SYSTEM_COPY,
    /** The finding's AI policy was turned off by the tenant or paused by the platform. */
    POLICY_DISABLED,
    LEGACY_V11_CUTOVER
}
