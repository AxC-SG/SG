package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.service.cbom.CbomFrameworkCoverageService;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Applications aligned with each supported framework (NIST IR 8547, NSA CNSA 2.0), calculated from current evidence. */
@RestController
@RequestMapping("/api/bom/cbom/framework-coverage")
public class CbomFrameworkCoverageController {
    private final WorkspaceService workspace;
    private final CbomFrameworkCoverageService coverage;

    public CbomFrameworkCoverageController(WorkspaceService workspace, CbomFrameworkCoverageService coverage) {
        this.workspace = workspace;
        this.coverage = coverage;
    }

    @GetMapping
    @PreAuthorize(CbomPolicyController.READERS)
    public CbomFrameworkCoverageService.Coverage coverage() {
        return coverage.coverage(workspace.getWorkspace());
    }
}
