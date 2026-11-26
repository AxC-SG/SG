package com.prototype.vulnwatch.controller;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.ownership.EntraSourceRequest;
import com.prototype.vulnwatch.service.ownership.OktaSourceRequest;
import com.prototype.vulnwatch.service.ownership.SourceRequest;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ConnectionTest;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.Preview;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ServiceNowSourceRequest;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.SourceView;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.SyncRequest;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Identity sources for directory sync (Phase 0B contract §1.1, §1.6). Configure, test, preview, enable, sync and resume need
 * CONFIGURE_IDENTITY_SOURCE (tenant admins); pause needs PAUSE_SOURCE. Credentials are write-only.
 *
 * <p>A create body names its {@code kind} ({@code SERVICENOW}, {@code ENTRA} or {@code OKTA}); an absent kind means
 * {@code SERVICENOW}, because the existing screen and callers never sent one. An update takes the stored source's kind.
 */
@RestController
@RequestMapping("/api/ownership/identity-sources")
public class IdentitySourceController {

    public record PauseRequest(String reason) { }

    public record EnableRequest(String previewToken) { }

    public record SyncNowRequest(Boolean complete) { }

    /** Reads request bodies per kind; unknown properties are ignored, as for the other bodies of this API. */
    private static final ObjectMapper BODY = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private final IdentitySourceService sources;
    private final RequestActorService actors;

    public IdentitySourceController(IdentitySourceService sources, RequestActorService actors) {
        this.sources = sources;
        this.actors = actors;
    }

    @GetMapping
    @PreAuthorize("@ownershipAuthorization.can('VIEW_IDENTITY_SOURCE')")
    public List<SourceView> list() {
        return sources.list();
    }

    @GetMapping("/{id}")
    @PreAuthorize("@ownershipAuthorization.can('VIEW_IDENTITY_SOURCE')")
    public SourceView get(@PathVariable UUID id) {
        return sources.get(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity source not found"));
    }

    @PostMapping
    @PreAuthorize("@ownershipAuthorization.can('CONFIGURE_IDENTITY_SOURCE')")
    public ResponseEntity<SourceView> create(@RequestBody JsonNode body) {
        JsonNode kind = body == null ? null : body.get("kind");
        String wanted = kind == null || kind.isNull() || kind.asText().isBlank() ? "SERVICENOW" : kind.asText().strip().toUpperCase(Locale.ROOT);
        return ResponseEntity.status(HttpStatus.CREATED).body(sources.create(parse(body, wanted), actor()));
    }

    @PutMapping("/{id}")
    @PreAuthorize("@ownershipAuthorization.can('CONFIGURE_IDENTITY_SOURCE')")
    public SourceView update(@PathVariable UUID id, @RequestBody JsonNode body) {
        String stored = sources.get(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity source not found")).kind();
        JsonNode kind = body == null ? null : body.get("kind");
        if (kind != null && !kind.isNull() && !kind.asText().isBlank() && !stored.equalsIgnoreCase(kind.asText().strip())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "The source is a " + stored + " source; its kind cannot change");
        }
        return sources.update(id, parse(body, stored), actor());
    }

    private static SourceRequest parse(JsonNode body, String kind) {
        if (body == null || !body.isObject()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "A source body is required");
        try {
            return switch (kind) {
                case "SERVICENOW" -> BODY.treeToValue(body, ServiceNowSourceRequest.class);
                case "ENTRA" -> BODY.treeToValue(body, EntraSourceRequest.class);
                case "OKTA" -> BODY.treeToValue(body, OktaSourceRequest.class);
                default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Kind must be SERVICENOW, ENTRA or OKTA");
            };
        } catch (JsonProcessingException unreadable) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The source request is not valid");
        }
    }

    @PostMapping("/{id}/test")
    @PreAuthorize("@ownershipAuthorization.can('CONFIGURE_IDENTITY_SOURCE')")
    public ConnectionTest test(@PathVariable UUID id) {
        return sources.testConnection(id, actor());
    }

    /** Sample rows carry full names and emails for tenant admins only (§1.6), so the response must never be cached. */
    @PostMapping("/{id}/preview")
    @PreAuthorize("@ownershipAuthorization.can('CONFIGURE_IDENTITY_SOURCE')")
    public ResponseEntity<Preview> preview(@PathVariable UUID id) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).header(HttpHeaders.PRAGMA, "no-cache")
                .body(sources.preview(id, actor()));
    }

    @PostMapping("/{id}/enable")
    @PreAuthorize("@ownershipAuthorization.can('CONFIGURE_IDENTITY_SOURCE')")
    public SourceView enable(@PathVariable UUID id, @RequestBody(required = false) EnableRequest req) {
        return sources.enable(id, req == null ? null : req.previewToken(), actor());
    }

    /** Queues a sync of an enabled source; {@code complete} asks for a complete scan (§1.5). The worker runs it. */
    @PostMapping("/{id}/sync")
    @PreAuthorize("@ownershipAuthorization.can('CONFIGURE_IDENTITY_SOURCE')")
    public ResponseEntity<SyncRequest> sync(@PathVariable UUID id, @RequestBody(required = false) SyncNowRequest req) {
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(sources.syncNow(id, req != null && Boolean.TRUE.equals(req.complete()), actor()));
    }

    @PostMapping("/{id}/pause")
    @PreAuthorize("@ownershipAuthorization.can('PAUSE_SOURCE')")
    public SourceView pause(@PathVariable UUID id, @RequestBody(required = false) PauseRequest req) {
        return sources.pause(id, req == null ? null : req.reason(), actor());
    }

    @PostMapping("/{id}/resume")
    @PreAuthorize("@ownershipAuthorization.can('CONFIGURE_IDENTITY_SOURCE')")
    public SourceView resume(@PathVariable UUID id) {
        return sources.resume(id, actor());
    }

    @PostMapping("/{id}/disable")
    @PreAuthorize("@ownershipAuthorization.can('CONFIGURE_IDENTITY_SOURCE')")
    public SourceView disable(@PathVariable UUID id) {
        return sources.disable(id, actor());
    }

    private String actor() {
        return actors.currentActor().userId();
    }
}
