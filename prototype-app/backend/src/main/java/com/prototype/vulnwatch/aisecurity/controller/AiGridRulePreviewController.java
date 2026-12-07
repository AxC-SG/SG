package com.prototype.vulnwatch.aisecurity.controller;

import com.prototype.vulnwatch.aisecurity.service.AiGridRulePreviewService;
import com.prototype.vulnwatch.aisecurity.service.AiGridRulePreviewService.Preview;
import com.prototype.vulnwatch.aisecurity.service.AiGridRulePreviewService.Result;
import com.prototype.vulnwatch.aisecurity.service.AiGridRulePreviewService.StartCommand;
import com.prototype.vulnwatch.service.RequestActorService;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/platform/ai-grid/validation")
@PreAuthorize("hasRole('PLATFORM_OWNER')")
public class AiGridRulePreviewController {
    private final AiGridRulePreviewService previews;
    private final RequestActorService actors;

    public AiGridRulePreviewController(AiGridRulePreviewService previews, RequestActorService actors) {
        this.previews = previews;
        this.actors = actors;
    }

    @PostMapping("/policies/{policyId}/previews")
    public Preview start(@PathVariable String policyId, @RequestBody StartCommand command) {
        return previews.start(policyId, command, actors.currentActor().userId());
    }

    @PostMapping("/previews/{previewId}/end")
    public void end(@PathVariable UUID previewId) {
        previews.end(previewId, actors.currentActor().userId());
    }

    @GetMapping("/previews/{previewId}/results")
    public List<Result> results(@PathVariable UUID previewId, @RequestParam UUID tenantId) {
        return previews.results(previewId, tenantId);
    }
}
