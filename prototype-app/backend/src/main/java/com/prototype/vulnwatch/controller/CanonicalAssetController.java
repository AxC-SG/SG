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
import com.prototype.vulnwatch.service.assetidentity.CanonicalCountRefresher;
import com.prototype.vulnwatch.service.assetidentity.CanonicalReadService;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.CanonicalAssetDetail;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.CanonicalAssetSummary;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.CoverageGaps;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.LinkEvent;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.Page;
import com.prototype.vulnwatch.service.assetidentity.CanonicalAssetQueryService.ReviewItem;
import java.util.List;
import java.util.Map;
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

    public record ReaderRequest(Boolean enabled) {
    }

    public record ExclusionRequest(String kind, String value, String reason) {
    }

    private final CanonicalAssetQueryService queries;
    private final AssetLinkingService linking;
    private final RequestActorService requestActorService;
    private final WorkspaceService workspaceService;
    private final AuditEventService auditEventService;
    private final CanonicalReadService reads;
    private final CanonicalCountRefresher counts;

    public CanonicalAssetController(CanonicalAssetQueryService queries, AssetLinkingService linking,
                                    RequestActorService requestActorService, WorkspaceService workspaceService,
                                    AuditEventService auditEventService, CanonicalReadService reads,
                                    CanonicalCountRefresher counts) {
        this.reads = reads;
        this.counts = counts;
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

    // ── Phase 4 reader switches (§10.3) ─────────────────────────────────────────────────────────

    /** Which consumers read canonical assets for this tenant; every tenant role may read it, so the UI can adapt. */
    @GetMapping("/readers")
    public Map<CanonicalReadService.Reader, Boolean> readers() {
        authorizedActor();
        return reads.readers();
    }

    @PutMapping("/readers/{reader}")
    @PreAuthorize(ADMIN)
    @SensitiveTenantAction("asset_link.reader_changed")
    public Map<CanonicalReadService.Reader, Boolean> setReader(@PathVariable("reader") String readerName,
                                                               @RequestBody ReaderRequest request) {
        RequestActor actor = authorizedActor();
        CanonicalReadService.Reader reader;
        try {
            reader = CanonicalReadService.Reader.valueOf(readerName.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException unknown) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown reader " + readerName + ".");
        }
        if (request == null || request.enabled() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "enabled is required.");
        }
        linking.setReader(reader, request.enabled(), actor.userId());
        audit("asset_link.reader_changed", workspaceService.getWorkspaceId(),
                "{\"reader\":\"" + reader + "\",\"enabled\":" + request.enabled() + "}");
        if (reader == CanonicalReadService.Reader.ASSET_COUNTS) {
            counts.refresh(workspaceService.getWorkspace());
        }
        return reads.readers();
    }

    /** Vulnerability findings grouped by canonical asset and vulnerability (FINDINGS_GROUPING, SLA, OWNERSHIP). */
    @GetMapping("/finding-groups")
    public CanonicalReadService.FindingGroupPage findingGroups(@RequestParam(required = false) String status,
                                                               @RequestParam(required = false) String severity,
                                                               @RequestParam(required = false) UUID canonicalAssetId,
                                                               @RequestParam(defaultValue = "0") int page,
                                                               @RequestParam(defaultValue = "50") int size) {
        authorizedActor();
        return reads.findingGroups(status, severity, canonicalAssetId, page, size);
    }

    @GetMapping("/{id}/owner")
    public CanonicalReadService.CanonicalOwner owner(@PathVariable UUID id) {
        authorizedActor();
        queries.detail(id);
        return reads.canonicalOwner(id);
    }

    @GetMapping("/campaign-counts/{campaignId}")
    public CanonicalReadService.CampaignCounts campaignCounts(@PathVariable UUID campaignId) {
        authorizedActor();
        return reads.campaignCounts(campaignId);
    }

    // ── Tenant exclusion lists (§9.2, D-6) ──────────────────────────────────────────────────────

    @GetMapping("/exclusions")
    @PreAuthorize(ADMIN)
    public List<AssetLinkingService.Exclusion> exclusions() {
        authorizedActor();
        return linking.listExclusions();
    }

    @PostMapping("/exclusions")
    @PreAuthorize(ADMIN)
    @SensitiveTenantAction("asset_link.exclusion_added")
    public AssetLinkingService.Exclusion addExclusion(@RequestBody ExclusionRequest request) {
        RequestActor actor = authorizedActor();
        if (request == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "kind and value are required.");
        AssetLinkingService.Exclusion added = linking.addExclusion(request.kind(), request.value(), request.reason(), actor.userId());
        audit("asset_link.exclusion_added", added.id(), "{\"kind\":\"" + added.kind() + "\"}");
        return added;
    }

    @DeleteMapping("/exclusions/{exclusionId}")
    @PreAuthorize(ADMIN)
    @SensitiveTenantAction("asset_link.exclusion_removed")
    public void removeExclusion(@PathVariable UUID exclusionId) {
        RequestActor actor = authorizedActor();
        linking.removeExclusion(exclusionId, actor.userId());
        audit("asset_link.exclusion_removed", exclusionId, "{}");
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
