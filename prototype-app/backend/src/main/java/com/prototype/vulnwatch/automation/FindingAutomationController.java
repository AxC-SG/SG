package com.prototype.vulnwatch.automation;

import com.prototype.vulnwatch.service.WorkspaceService;
import java.util.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;

@RestController
@RequestMapping("/api/finding-automation")
@PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR','READER','PLATFORM_OWNER')")
public class FindingAutomationController {
    private final WorkspaceService workspace;
    private final FindingAutomationStore store;
    private final FindingAutomationExecutor executor;
    public FindingAutomationController(WorkspaceService workspace,FindingAutomationStore store,FindingAutomationExecutor executor){this.workspace=workspace;this.store=store;this.executor=executor;}
    @GetMapping("/scope-options") public Object options(){return store.options(workspace.getWorkspace());}
    @GetMapping("/policies") public Object list(){return store.response(store.list(workspace.getWorkspace()));}
    @PostMapping("/policies") @PreAuthorize("hasAnyRole('TENANT_ADMIN','PLATFORM_OWNER')") public Object create(@RequestBody FindingAutomationPolicy policy){return Map.of("id",store.save(workspace.getWorkspace(),null,policy));}
    @PutMapping("/policies/{id}") @PreAuthorize("hasAnyRole('TENANT_ADMIN','PLATFORM_OWNER')") public Object update(@PathVariable UUID id,@RequestBody FindingAutomationPolicy policy){return Map.of("id",store.save(workspace.getWorkspace(),id,policy));}
    @DeleteMapping("/policies/{id}") @PreAuthorize("hasAnyRole('TENANT_ADMIN','PLATFORM_OWNER')") public void delete(@PathVariable UUID id){store.delete(workspace.getWorkspace(),id);}
    @PostMapping("/preview") @PreAuthorize("hasAnyRole('TENANT_ADMIN','PLATFORM_OWNER')") public Object preview(@RequestBody FindingAutomationPolicy policy){return executor.preview(workspace.getWorkspace(),policy);}
    public record ExecuteRequest(UUID requestKey) { }
    @PostMapping("/policies/{id}/execute") @PreAuthorize("hasAnyRole('TENANT_ADMIN','PLATFORM_OWNER')") public Object execute(@PathVariable UUID id,@RequestBody ExecuteRequest request){if(request.requestKey()==null)throw new IllegalArgumentException("A request key is required");return Map.of("id",store.enqueue(workspace.getWorkspace(),id,FindingAutomationPolicy.Trigger.MANUAL,request.requestKey()));}
    @PostMapping("/runs/{id}/retry") @PreAuthorize("hasAnyRole('TENANT_ADMIN','PLATFORM_OWNER')") public void retry(@PathVariable UUID id){store.retry(workspace.getWorkspace(),id);}
    @PostMapping("/incidents/{id}/retry") @PreAuthorize("hasAnyRole('TENANT_ADMIN','PLATFORM_OWNER')") public void retryIncident(@PathVariable UUID id){store.retryIncident(workspace.getWorkspace(),id);}
    @GetMapping("/runs") public Object runs(){return store.response(store.runs(workspace.getWorkspace()));}
    @GetMapping("/runs/{id}/items") public Object items(@PathVariable UUID id){return store.response(store.items(workspace.getWorkspace(),id));}
}
