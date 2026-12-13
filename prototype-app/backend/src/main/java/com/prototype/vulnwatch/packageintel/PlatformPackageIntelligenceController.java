package com.prototype.vulnwatch.packageintel;

import java.security.Principal;
import java.util.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/platform/package-intelligence")
@PreAuthorize("hasRole('PLATFORM_OWNER')")
public class PlatformPackageIntelligenceController {
    private final PackagePlatformStore store;
    private final PackageAdvisoryStagingService advisoryStaging;
    public PlatformPackageIntelligenceController(PackagePlatformStore store,PackageAdvisoryStagingService advisoryStaging){this.store=store;this.advisoryStaging=advisoryStaging;}
    @GetMapping public Map<String,Object> status(){return store.health();}
    @GetMapping("/packages") public List<Map<String,Object>> catalogue(@RequestParam(required=false) UUID after){return store.catalogue(after);}
    @GetMapping("/packages/{id}/history") public List<Map<String,Object>> history(@PathVariable UUID id){return store.history(id);}
    @PostMapping("/packages/{id}/stage-advisories") public Map<String,Object> stage(@PathVariable UUID id,Principal actor){return com.prototype.vulnwatch.service.TenantContext.runAsPlatform(()->advisoryStaging.stage(id,actor.getName()));}
    public record Settings(boolean enabled,boolean graphEnabled) { }
    @PutMapping("/settings") public Map<String,Object> settings(@RequestBody Settings settings,Principal actor){store.settings(settings.enabled(),settings.graphEnabled(),actor.getName());return store.health();}
    @PostMapping("/packages/{id}/withdraw") public void withdraw(@PathVariable UUID id,Principal actor){store.withdraw(id,actor.getName());}
}
