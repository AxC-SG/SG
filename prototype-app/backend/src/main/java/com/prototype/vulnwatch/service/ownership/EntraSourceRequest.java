package com.prototype.vulnwatch.service.ownership;

import java.util.List;

/**
 * An Entra ID source. {@code groupIds} is the scope (empty means every group); {@code clientSecret} is write-only and a
 * null one keeps the stored secret on update. {@code toString} never shows the secret.
 */
public record EntraSourceRequest(String displayName, String directoryTenantId, String clientId, String clientSecret,
                                 List<String> groupIds, String schedule, Long version) implements SourceRequest {

    @Override
    public String kind() {
        return "ENTRA";
    }

    @Override
    public String toString() {
        return "EntraSourceRequest[redacted]";
    }
}
