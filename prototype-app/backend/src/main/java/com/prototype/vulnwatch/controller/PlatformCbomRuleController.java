package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.cbom.CbomRulePauseService;
import com.prototype.vulnwatch.service.cbom.CbomRulePauseService.PlatformRule;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** The one platform control over crypto rules: pause a rule for every tenant, and resume it. */
@RestController
@RequestMapping("/api/platform/cbom/rules")
@PreAuthorize("hasRole('PLATFORM_OWNER')")
public class PlatformCbomRuleController {
    private final CbomRulePauseService pauses;
    private final RequestActorService actors;

    public PlatformCbomRuleController(CbomRulePauseService pauses, RequestActorService actors) {
        this.pauses = pauses;
        this.actors = actors;
    }

    public record ReasonRequest(String reason) { }

    @GetMapping
    public List<PlatformRule> rules() { return pauses.rules(); }

    @PostMapping("/{ruleId}/pause")
    public PlatformRule pause(@PathVariable String ruleId, @RequestBody ReasonRequest request) {
        return pauses.pause(ruleId, request.reason(), actors.currentActor().userId());
    }

    @PostMapping("/{ruleId}/resume")
    public PlatformRule resume(@PathVariable String ruleId, @RequestBody ReasonRequest request) {
        return pauses.resume(ruleId, request.reason(), actors.currentActor().userId());
    }
}
