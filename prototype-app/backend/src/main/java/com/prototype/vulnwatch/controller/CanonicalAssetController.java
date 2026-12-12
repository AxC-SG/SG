package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.security.SensitiveTenantAction;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.RequestActor;
import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService.Action;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService.Preview;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService.Resolution;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService.Summary;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.CanonicalAssetDetail;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.CanonicalAssetSummary;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.CoverageGaps;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.LinkEvent;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.Page;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.ReviewItem;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Canonical (deduplicated) assets: source assets that describe the same real-world host, linked on strong evidence
 * (asset dedup requirements §11.1). Reads are open to every tenant role; manual links, unlinks, review decisions and
 * the automatic-linking pause need {@code TENANT_ADMIN} or {@code INVENTORY_ADMIN}, are audited, and (except the
 * pause) need the token from {@code link-preview}.
 */
@RestController
@RequestMapping("/api/inventory/canonical-assets")
public class CanonicalAssetController {

    private static final String ADMIN = "hasAnyRole('TENANT_ADMIN','INVENTORY_ADMIN')";

    public record ManualLinkRequest(UUID assetId, String previewToken) {
    }

    public record ResolveRequest(Resolution resolution, String previewToken) {
    }

    public record SettingsRequest(Boolean autoLinkPaused) {
    }

    public record SettingsResponse(boolean autoLinkPaused) {
    }

    private final CanonicalAssetQueryService queries;
    private final AssetLinkingService linking;
    private final RequestActorService requestActorService;
    private final WorkspaceService workspaceService;
    private final AuditEventService auditEventService;

    public CanonicalAssetController(CanonicalAssetQueryService queries, AssetLinkingService linking,
                                    RequestActorService requestActorService, WorkspaceService workspaceService,
                                    AuditEventService auditEventService) {
        this.queries = queries;
        this.linking = linking;
        this.requestActorService = requestActorService;
        this.workspaceService = workspaceService;
        this.auditEventService = auditEventService;
    }

    @GetMapping
    public Page<CanonicalAssetSummary> list(@RequestParam(required = false) String type,
                                            @RequestParam(required = false) String source,
                                            @RequestParam(required = false) String status,
                                            @RequestParam(required = false) Boolean hasGap,
                                            @RequestParam(required = false) Integer minMembers,
                                            @RequestParam(defaultValue = "0") int page,
                                            @RequestParam(defaultValue = "50") int size) {
        authorizedActor();
        return queries.list(type, source, status, hasGap, minMembers, page, size);
    }

    @GetMapping("/{id}")
    public CanonicalAssetDetail detail(@PathVariable UUID id) {
        authorizedActor();
        return queries.detail(id);
    }

    @GetMapping("/by-asset/{assetId}")
    public CanonicalAssetDetail byAsset(@PathVariable UUID assetId) {
        authorizedActor();
        return queries.byAsset(assetId);
    }

    @GetMapping("/{id}/link-history")
    public List<LinkEvent> linkHistory(@PathVariable UUID id) {
        authorizedActor();
        return queries.linkHistory(id);
    }

    @GetMapping("/coverage-gaps")
    public CoverageGaps coverageGaps(@RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "50") int size) {
        authorizedActor();
        return queries.coverageGaps(page, size);
    }

    @GetMapping("/review-items")
    @PreAuthorize(ADMIN)
    public Page<ReviewItem> reviewItems(@RequestParam(required = false) String status,
                                        @RequestParam(defaultValue = "0") int page,
                                        @RequestParam(defaultValue = "50") int size) {
        authorizedActor();
        return queries.reviewItems(status, page, size);
    }

    @GetMapping("/link-preview")
    @PreAuthorize(ADMIN)
    public Preview linkPreview(@RequestParam Action action,
                               @RequestParam(required = false) UUID canonicalAssetId,
                               @RequestParam(required = false) UUID assetId,
                               @RequestParam(required = false) UUID reviewItemId,
                               @RequestParam(required = false) Resolution resolution) {
        authorizedActor();
        if (action == Action.RESOLVE ? reviewItemId == null : (canonicalAssetId == null || assetId == null)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "LINK and UNLINK need canonicalAssetId and assetId; RESOLVE needs reviewItemId and resolution.");
        }
        return linking.preview(action, canonicalAssetId, assetId, reviewItemId, resolution);
    }

    @PostMapping("/{id}/members")
    @PreAuthorize(ADMIN)
    @SensitiveTenantAction("asset_link.manual_link")
    public CanonicalAssetDetail manualLink(@PathVariable UUID id, @RequestBody ManualLinkRequest request) {
        RequestActor actor = authorizedActor();
        if (request == null || request.assetId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "assetId is required.");
        }
        Summary summary = linking.manualLink(id, request.assetId(), request.previewToken(), actor.userId());
        audit("asset_link.manual_link", id, "{\"assetId\":\"" + request.assetId() + "\",\"canonicalAssets\":" + summary.canonicalAssets() + "}");
        return queries.byAsset(request.assetId());
    }

    @DeleteMapping("/{id}/members/{assetId}")
    @PreAuthorize(ADMIN)
    @SensitiveTenantAction("asset_link.manual_unlink")
    public CanonicalAssetDetail manualUnlink(@PathVariable UUID id, @PathVariable UUID assetId,
                                             @RequestParam String previewToken,
                                             @RequestParam(required = false) String reason) {
        RequestActor actor = authorizedActor();
        linking.manualUnlink(id, assetId, reason, previewToken, actor.userId());
        audit("asset_link.manual_unlink", id, "{\"assetId\":\"" + assetId + "\"}");
        return queries.byAsset(assetId);
    }

    @PostMapping("/review-items/{reviewItemId}/resolve")
    @PreAuthorize(ADMIN)
    @SensitiveTenantAction("asset_link.review_resolved")
    public Summary resolve(@PathVariable UUID reviewItemId, @RequestBody ResolveRequest request) {
        RequestActor actor = authorizedActor();
        if (request == null || request.resolution() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "resolution is required.");
        }
        Summary summary = linking.resolveReview(reviewItemId, request.resolution(), request.previewToken(), actor.userId());
        audit("asset_link.review_resolved", reviewItemId, "{\"resolution\":\"" + request.resolution() + "\"}");
        return summary;
    }

    @GetMapping("/settings")
    @PreAuthorize(ADMIN)
    public SettingsResponse settings() {
        authorizedActor();
        return new SettingsResponse(linking.isPaused());
    }

    @PutMapping("/settings")
    @PreAuthorize(ADMIN)
    @SensitiveTenantAction("asset_link.settings_changed")
    public SettingsResponse updateSettings(@RequestBody SettingsRequest request) {
        RequestActor actor = authorizedActor();
        if (request == null || request.autoLinkPaused() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "autoLinkPaused is required.");
        }
        linking.setPaused(request.autoLinkPaused(), actor.userId());
        audit("asset_link.settings_changed", workspaceService.getWorkspaceId(), "{\"autoLinkPaused\":" + request.autoLinkPaused() + "}");
        return new SettingsResponse(request.autoLinkPaused());
    }

    private void audit(String action, UUID target, String details) {
        auditEventService.record(action, "canonical_asset", String.valueOf(target), details);
    }

    /** Resolving the workspace pins the request to the caller's tenant before any query runs, as for inventory reads. */
    private RequestActor authorizedActor() {
        workspaceService.getWorkspace();
        return requestActorService.currentActor();
    }
}
