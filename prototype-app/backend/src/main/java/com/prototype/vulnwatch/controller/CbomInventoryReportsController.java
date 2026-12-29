package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.service.cbom.CbomInventoryReportsService;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/bom/cbom/inventory-reports")
public class CbomInventoryReportsController {
    private final WorkspaceService workspace;
    private final CbomInventoryReportsService reports;
    public CbomInventoryReportsController(WorkspaceService workspace, CbomInventoryReportsService reports) {
        this.workspace = workspace;
        this.reports = reports;
    }
    @GetMapping
    @PreAuthorize(CbomPolicyController.READERS)
    public CbomInventoryReportsService.Report report(@RequestParam(required = false) UUID applicationId) {
        return reports.read(workspace.getWorkspace().getId(), applicationId);
    }
}
