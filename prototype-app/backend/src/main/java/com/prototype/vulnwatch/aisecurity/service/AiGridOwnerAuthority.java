package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.Domain;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.State;
import org.springframework.stereotype.Component;

/**
 * Answers one question for the AI Grid legacy owner writers (Ownership Release 3, E5): is the tenant's AI_GRID domain
 * CANONICAL? Once it is, the owner columns, the finding {@code owner_group} stamps and the legacy confirm path are
 * silent, and every owner change goes through the single ownership writers. LEGACY and DARK keep today's behavior.
 */
@Component
public class AiGridOwnerAuthority {

    private final OwnershipAuthorityService authority;

    public AiGridOwnerAuthority(OwnershipAuthorityService authority) {
        this.authority = authority;
    }

    /** Must run in a tenant context. */
    public boolean canonical() {
        return authority.stateFor(Domain.AI_GRID) == State.CANONICAL;
    }
}
