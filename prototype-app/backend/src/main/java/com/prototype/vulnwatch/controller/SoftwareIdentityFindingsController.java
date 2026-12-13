package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.dto.FindingPageResponse;
import com.prototype.vulnwatch.service.SoftwareIdentityFindingsService;
import com.prototype.vulnwatch.service.WorkspaceService;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/inventory/software-identities")
public class SoftwareIdentityFindingsController {
    private final SoftwareIdentityFindingsService findings;
    private final WorkspaceService workspace;
    public SoftwareIdentityFindingsController(SoftwareIdentityFindingsService findings,WorkspaceService workspace) {
        this.findings=findings;this.workspace=workspace;
    }
    @GetMapping("/{identityId}/findings")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','INVENTORY_ADMIN','TENANT_ADMIN','CREATOR','OPERATOR')")
    public FindingPageResponse list(@PathVariable UUID identityId,@RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="50") int size) {
        return findings.list(workspace.getWorkspace(),identityId,page,size);
    }
}
