package com.prototype.vulnwatch.packageintel;

import com.prototype.vulnwatch.service.WorkspaceService;
import java.security.Principal;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/package-intelligence")
@PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR','READ_ONLY_AUDITOR')")
public class PackageIntelligenceController {
    static final String WRITE="hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR')";
    private final WorkspaceService workspace;
    private final TenantPackageIntelligenceService service;
    private final PackageRefreshService refreshes;
    public PackageIntelligenceController(WorkspaceService workspace,TenantPackageIntelligenceService service,PackageRefreshService refreshes){this.workspace=workspace;this.service=service;this.refreshes=refreshes;}
    @GetMapping("/components/{id}") public TenantPackageIntelligenceService.Evidence component(@PathVariable UUID id){return service.component(workspace.getWorkspace(),id,false);}
    @PreAuthorize(WRITE)
    @PostMapping("/components/{id}/refresh") @ResponseStatus(HttpStatus.ACCEPTED)
    public TenantPackageIntelligenceService.Evidence refresh(@PathVariable UUID id){return service.component(workspace.getWorkspace(),id,true);}
    @GetMapping("/software/{id}") public List<TenantPackageIntelligenceService.Evidence> software(@PathVariable UUID id){return service.software(workspace.getWorkspace(),id,false);}
    @PreAuthorize(WRITE)
    @PostMapping("/software/{id}/refresh") @ResponseStatus(HttpStatus.ACCEPTED)
    public List<TenantPackageIntelligenceService.Evidence> refreshSoftware(@PathVariable UUID id){return service.software(workspace.getWorkspace(),id,true);}
    @PreAuthorize(WRITE)
    @PostMapping("/scopes/{kind}/{id}/refresh") @ResponseStatus(HttpStatus.ACCEPTED)
    public Map<String,Object> scope(@PathVariable String kind,@PathVariable UUID id,Principal actor){return refreshes.enqueue(workspace.getWorkspace(),kind,id,actor.getName());}
    @GetMapping("/refresh-jobs/{id}") public Map<String,Object> job(@PathVariable UUID id){return refreshes.job(workspace.getWorkspace(),id);}
    @PreAuthorize(WRITE)
    @PostMapping("/refresh-jobs/{id}/cancel") public void cancel(@PathVariable UUID id){refreshes.cancel(workspace.getWorkspace(),id);}
    @PostMapping("/components/statuses")
    public List<TenantPackageIntelligenceService.Status> statuses(@RequestBody List<UUID> ids){return service.statuses(workspace.getWorkspace(),ids);}
    @GetMapping("/policy") public TenantPackageIntelligenceService.Policy policy(){return service.policy(workspace.getWorkspace());}
    @PutMapping("/policy") @PreAuthorize("hasAnyRole('TENANT_ADMIN','CREATOR')")
    public TenantPackageIntelligenceService.Policy policy(@RequestBody TenantPackageIntelligenceService.Policy policy,Principal actor){return service.policy(workspace.getWorkspace(),policy,actor.getName());}
}
