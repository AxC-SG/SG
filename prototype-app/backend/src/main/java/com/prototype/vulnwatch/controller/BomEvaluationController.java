package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.*;
import java.util.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.http.HttpStatus;

@RestController
@RequestMapping("/api/bom/evaluations")
@PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR')")
public class BomEvaluationController {
    private final WorkspaceService workspace;
    private final BomEvaluationService service;
    private final RequestActorService actors;
    public BomEvaluationController(WorkspaceService workspace,BomEvaluationService service,RequestActorService actors) {
        this.workspace=workspace;this.service=service;this.actors=actors;
    }
    @PostMapping("/scope/preview") public BomEvaluationService.ScopePreview preview(@RequestBody BomEvaluationService.ScopeRequest request) { return service.preview(workspace.getWorkspace(),request); }
    @PostMapping("/scope") @ResponseStatus(HttpStatus.ACCEPTED)
    public List<BomEvaluationService.Accepted> startScope(@RequestBody BomEvaluationService.ScopeRequest request) { return service.enqueueScope(workspace.getWorkspace(),request,actors.currentActor().userId()); }
    @GetMapping("/application/{applicationId}")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR','READ_ONLY_AUDITOR')")
    public BomEvaluationService.ApplicationStatus applicationStatus(@PathVariable UUID applicationId) {
        return service.applicationStatus(workspace.getWorkspace(),applicationId);
    }
    @GetMapping("/application/{applicationId}/warnings")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR','READ_ONLY_AUDITOR')")
    public List<BomEvaluationService.ApplicationWarning> applicationWarnings(@PathVariable UUID applicationId) {
        return service.applicationWarnings(workspace.getWorkspace(),applicationId);
    }
    @GetMapping("/applications") public List<Map<String,Object>> applications() { return service.applications(workspace.getWorkspace()); }
    @GetMapping public List<Map<String,Object>> recent() { return service.recent(workspace.getWorkspace()); }
    @PostMapping("/bom/{bomId}") @ResponseStatus(HttpStatus.ACCEPTED)
    public BomEvaluationService.Accepted start(@PathVariable UUID bomId,@RequestBody BomEvaluationService.Request request) {
        return service.enqueue(workspace.getWorkspace(),bomId,request.mode(),actors.currentActor().userId(),"MANUAL");
    }
    @GetMapping("/bom/{bomId}") public List<Map<String,Object>> list(@PathVariable UUID bomId) { return service.list(workspace.getWorkspace(),bomId); }
    @GetMapping("/{id}/events") public List<Map<String,Object>> events(@PathVariable UUID id,@RequestParam(defaultValue="0") long after) { return service.events(workspace.getWorkspace(),id,after); }
    @GetMapping("/{id}/outcomes") public List<Map<String,Object>> outcomes(@PathVariable UUID id) { return service.outcomes(workspace.getWorkspace(),id); }
    @PostMapping("/{id}/cancel") public void cancel(@PathVariable UUID id) { service.cancel(workspace.getWorkspace(),id); }
    @PostMapping("/{id}/retry") public void retry(@PathVariable UUID id) { service.retry(workspace.getWorkspace(),id); }
    @GetMapping("/bom/{bomId}/schedule") public Map<String,Object> schedule(@PathVariable UUID bomId) { return service.schedule(workspace.getWorkspace(),bomId); }
    @PutMapping("/bom/{bomId}/schedule")
    @PreAuthorize("hasAnyRole('INVENTORY_ADMIN','TENANT_ADMIN','CREATOR')")
    public void schedule(@PathVariable UUID bomId,@RequestBody BomEvaluationService.Schedule schedule) { service.schedule(workspace.getWorkspace(),bomId,schedule); }
}
