package com.prototype.vulnwatch.service.ownership;

/**
 * What an admin submits to configure an identity source, one shape per provider kind. Secrets in these requests are
 * write-only: they are encrypted on save and never returned.
 */
public sealed interface SourceRequest permits IdentitySourceService.ServiceNowSourceRequest, EntraSourceRequest, OktaSourceRequest {

    String displayName();

    /** The {@code identity_source.kind} this request configures. */
    String kind();
}
