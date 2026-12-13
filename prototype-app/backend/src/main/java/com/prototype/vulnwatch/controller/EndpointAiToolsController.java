package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.aisecurity.service.AiSecurityAccessService;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.EndpointAiToolsService;
import com.prototype.vulnwatch.service.WorkspaceService;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * AI tools on endpoints (AI Inventory): catalogued AI applications in host software inventory, from every source.
 * Read-only, for every tenant role that reads inventory, behind the {@code ai.security} entitlement like the rest of
 * AI Inventory.
 */
@RestController
@RequestMapping("/api/inventory/ai-tools")
public class EndpointAiToolsController {

    private final WorkspaceService workspaceService;
    private final AiSecurityAccessService accessService;
    private final EndpointAiToolsService tools;

    public EndpointAiToolsController(WorkspaceService workspaceService, AiSecurityAccessService accessService,
                                     EndpointAiToolsService tools) {
        this.workspaceService = workspaceService;
        this.accessService = accessService;
        this.tools = tools;
    }

    @GetMapping
    public EndpointAiToolsService.Summary list() {
        entitledWorkspace();
        return tools.summary();
    }

    @GetMapping("/{toolKey}/machines")
    public EndpointAiToolsService.ToolMachines machines(@PathVariable String toolKey) {
        entitledWorkspace();
        EndpointAiToolsService.ToolMachines result = tools.machines(toolKey);
        if (result == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No endpoint runs this AI tool");
        return result;
    }

    private Tenant entitledWorkspace() {
        Tenant tenant = workspaceService.getWorkspace();
        accessService.assertEntitled(tenant);
        return tenant;
    }
}
