package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.*;
import com.prototype.vulnwatch.dto.FindingPageResponse;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;

@RestController
@RequestMapping("/api/bom/applications")
@PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR')")
public class ApplicationFindingsController {
    private final WorkspaceService workspace;
    private final ApplicationFindingsService findings;
    public ApplicationFindingsController(WorkspaceService workspace,ApplicationFindingsService findings) {this.workspace=workspace;this.findings=findings;}
    @GetMapping("/{id}/findings") public FindingPageResponse list(@PathVariable UUID id,@RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="50") int size) {
        return findings.list(workspace.getWorkspace(),id,page,size);
    }
}
