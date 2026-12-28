package com.prototype.vulnwatch.controller;
import com.prototype.vulnwatch.security.SensitiveTenantAction;
import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.service.cbom.*;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/bom/cbom/applications/{assetId}/libraries/{componentId}/source-review")
public class CbomLibraryUsageController {
    private final WorkspaceService workspace;
    private final RequestActorService actors;
    private final CbomLibraryUsageReviewService reviews;
    private final CbomApplicationReadinessService readiness;
    private final CbomReadinessQueryService queries;
    public CbomLibraryUsageController(WorkspaceService workspace,RequestActorService actors,CbomLibraryUsageReviewService reviews,
                                     CbomApplicationReadinessService readiness,CbomReadinessQueryService queries) {
        this.workspace=workspace;this.actors=actors;this.reviews=reviews;this.readiness=readiness;this.queries=queries;
    }
    @PutMapping
    @PreAuthorize("hasAnyRole('TENANT_ADMIN','INVENTORY_ADMIN')")
    @SensitiveTenantAction("cbom.library.source_usage_reviewed")
    public CbomReadinessQueryService.Detail review(@PathVariable UUID assetId,@PathVariable UUID componentId,
                                                   @RequestBody CbomLibraryUsageReviewService.Review review) {
        var tenant=workspace.getWorkspace();
        reviews.record(tenant,assetId,componentId,review,String.valueOf(actors.currentActor().userId()));
        readiness.recompute(tenant,assetId);
        return queries.detail(tenant,assetId).orElseThrow();
    }
}
