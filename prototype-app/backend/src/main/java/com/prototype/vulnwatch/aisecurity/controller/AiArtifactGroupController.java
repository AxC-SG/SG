package com.prototype.vulnwatch.aisecurity.controller;

import com.prototype.vulnwatch.aisecurity.service.AiArtifactGroupService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityAccessService;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.WorkspaceService;
import java.util.List;
import java.util.UUID;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only AI artifact groups (asset dedup requirements §17.5): MCP endpoints, declared-resource groups and model
 * roll-ups. Every tenant role may read; the tenant must be entitled to {@code ai.security}.
 */
@RestController
@RequestMapping("/api/ai-security/artifact-groups")
public class AiArtifactGroupController {

    private final WorkspaceService workspaceService;
    private final AiSecurityAccessService accessService;
    private final AiArtifactGroupService groups;

    public AiArtifactGroupController(WorkspaceService workspaceService, AiSecurityAccessService accessService,
                                     AiArtifactGroupService groups) {
        this.workspaceService = workspaceService;
        this.accessService = accessService;
        this.groups = groups;
    }

    @GetMapping
    public List<AiArtifactGroupService.Group> list(@RequestParam(required = false) String kind) {
        tenant();
        return groups.list(kind);
    }

    @GetMapping("/{id}")
    public AiArtifactGroupService.GroupDetail detail(@PathVariable UUID id) {
        tenant();
        return groups.detail(id);
    }

    private Tenant tenant() {
        Tenant tenant = workspaceService.getWorkspace();
        accessService.assertEntitled(tenant);
        return tenant;
    }
}
