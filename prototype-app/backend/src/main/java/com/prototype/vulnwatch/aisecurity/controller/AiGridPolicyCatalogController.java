package com.prototype.vulnwatch.aisecurity.controller;

import com.prototype.vulnwatch.aisecurity.service.AiGridPolicyCatalogService;
import com.prototype.vulnwatch.aisecurity.service.AiGridPolicyCatalogService.CatalogPolicy;
import com.prototype.vulnwatch.aisecurity.service.AiGridPolicyCatalogService.PolicyDetail;
import com.prototype.vulnwatch.aisecurity.service.AiGridPolicyCatalogService.PolicyVersion;
import com.prototype.vulnwatch.service.RequestActorService;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/platform/ai-grid/policies")
@PreAuthorize("hasRole('PLATFORM_OWNER')")
public class AiGridPolicyCatalogController {
    private final AiGridPolicyCatalogService catalog;
    private final RequestActorService actors;

    public AiGridPolicyCatalogController(AiGridPolicyCatalogService catalog, RequestActorService actors) {
        this.catalog = catalog;
        this.actors = actors;
    }

    @GetMapping
    public List<CatalogPolicy> list() { return catalog.policies(); }

    @GetMapping("/{policyId}/versions")
    public List<PolicyVersion> versions(@PathVariable String policyId) { return catalog.versions(policyId); }

    @GetMapping("/{policyId}/versions/{version}")
    public PolicyDetail detail(@PathVariable String policyId, @PathVariable String version) {
        return catalog.detail(policyId, version);
    }

    @PostMapping("/{policyId}/pause")
    public CatalogPolicy pause(@PathVariable String policyId) {
        return catalog.setPaused(policyId, true, actors.currentActor().userId());
    }

    @PostMapping("/{policyId}/resume")
    public CatalogPolicy resume(@PathVariable String policyId) {
        return catalog.setPaused(policyId, false, actors.currentActor().userId());
    }
}
