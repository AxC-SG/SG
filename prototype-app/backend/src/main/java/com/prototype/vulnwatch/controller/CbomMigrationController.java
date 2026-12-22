package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.service.cbom.CbomMigrationService;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** The migration block of a crypto finding (plan F8). */
@RestController
@RequestMapping("/api/bom/cbom/findings")
public class CbomMigrationController {

    private final WorkspaceService workspace;
    private final CbomMigrationService migrations;

    public CbomMigrationController(WorkspaceService workspace, CbomMigrationService migrations) {
        this.workspace = workspace;
        this.migrations = migrations;
    }

    @GetMapping("/{cbomFindingId}/migration")
    @PreAuthorize(CbomPolicyController.READERS)
    public CbomMigrationService.Migration migration(@PathVariable UUID cbomFindingId,
                                                    @RequestParam(required = false) UUID findingId) {
        return migrations.migration(workspace.getWorkspace(), cbomFindingId, findingId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "CBOM finding not found."));
    }
}
