package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.cbom.CbomRulePauseService;
import com.prototype.vulnwatch.service.cbom.CbomRulePauseService.PlatformRule;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** The one platform control over crypto rules: pause one or more for every tenant, and resume them. */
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

    public record PauseRequest(List<String> ruleIds, String reason) { }

    @GetMapping
    public List<PlatformRule> rules() { return pauses.rules(); }

    @PostMapping("/pause")
    public List<PlatformRule> pause(@RequestBody PauseRequest request) {
        return pauses.setPaused(request.ruleIds(), true, request.reason(), actors.currentActor().userId());
    }

    @PostMapping("/resume")
    public List<PlatformRule> resume(@RequestBody PauseRequest request) {
        return pauses.setPaused(request.ruleIds(), false, request.reason(), actors.currentActor().userId());
    }
}
