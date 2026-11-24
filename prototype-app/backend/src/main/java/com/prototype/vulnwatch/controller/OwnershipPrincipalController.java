package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.ownership.OwnershipPrincipalService;
import com.prototype.vulnwatch.service.ownership.OwnershipPrincipalService.Principal;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Application principals for pickers (finding assignee, investigation lead): active members of this workspace,
 * {@code {id, displayName}} only. Principal IDs are {@code platform.app_users.id}, the target of the stored assignee and lead.
 */
@RestController
@RequestMapping("/api/ownership/principals")
public class OwnershipPrincipalController {

    private final OwnershipPrincipalService principals;

    public OwnershipPrincipalController(OwnershipPrincipalService principals) {
        this.principals = principals;
    }

    @GetMapping
    @PreAuthorize("@ownershipAuthorization.can('VIEW_PRINCIPALS')")
    public List<Principal> search(@RequestParam(required = false) String q, @RequestParam(required = false) Integer limit) {
        return principals.search(q, limit);
    }

    @GetMapping("/{id}")
    @PreAuthorize("@ownershipAuthorization.can('VIEW_PRINCIPALS')")
    public Principal get(@PathVariable UUID id) {
        return principals.get(id);
    }
}
