package com.prototype.vulnwatch.service.ownership;

import java.util.List;

/**
 * An Okta source. Exactly one of {@code privateKeyPem} and {@code apiToken} authenticates it; both are write-only, and
 * on update both null keeps the stored one. {@code toString} never shows either.
 */
public record OktaSourceRequest(String displayName, String orgUrl, String clientId, String privateKeyPem, String apiToken,
                                List<String> groupIds, String schedule, Long version) implements SourceRequest {

    @Override
    public String kind() {
        return "OKTA";
    }

    @Override
    public String toString() {
        return "OktaSourceRequest[redacted]";
    }
}
