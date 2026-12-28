package com.prototype.vulnwatch.service;

/** This binary requires BOM evaluation, asset linking, and malicious-package notification schemas. */
public final class TenantSchemaCompatibility {
    public static final int REQUIRED_MINIMUM=118;
    public static final int SUPPORTED_MAXIMUM=118;
    private TenantSchemaCompatibility() { }
    public static boolean supports(int version,int configuredMinimum,int configuredMaximum) {
        return version>=Math.max(REQUIRED_MINIMUM,configuredMinimum) && version<=Math.min(SUPPORTED_MAXIMUM,configuredMaximum);
    }
}
