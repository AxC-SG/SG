package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.dto.FindingResponse;
import com.prototype.vulnwatch.service.BomInventoryReadService;
import com.prototype.vulnwatch.service.FindingQueryService;
import com.prototype.vulnwatch.service.WorkspaceService;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/bom/components")
public class BomComponentFindingsController {
    private final WorkspaceService workspace;
    private final BomInventoryReadService components;
    private final FindingQueryService findings;

    public BomComponentFindingsController(WorkspaceService workspace, BomInventoryReadService components,
                                         FindingQueryService findings) {
        this.workspace = workspace;
        this.components = components;
        this.findings = findings;
    }

    @GetMapping("/{componentId}/correlation")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR')")
    public List<BomInventoryReadService.CorrelationExplanation> explanations(@PathVariable UUID componentId) {
        return components.correlationExplanations(workspace.getWorkspace(),componentId);
    }

    @org.springframework.transaction.annotation.Transactional(readOnly = true)
    @GetMapping("/{componentId}/findings")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR')")
    public List<FindingResponse> list(@PathVariable UUID componentId) {
        return components.getComponentFindings(workspace.getWorkspace(), componentId).stream()
                .map(findings::toResponse).toList();
    }
}
