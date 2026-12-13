package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.*;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/bom/applications")
@PreAuthorize("hasAnyRole('INVENTORY_ADMIN','TENANT_ADMIN','CREATOR')")
public class BomApplicationController {
    private final WorkspaceService workspace;
    private final BomApplicationService service;
    public BomApplicationController(WorkspaceService workspace,BomApplicationService service) {this.workspace=workspace;this.service=service;}
    @GetMapping public List<BomApplicationService.Application> list() {return service.list(workspace.getWorkspace());}
    @PostMapping("/binding") public BomApplicationService.Binding bind(@RequestBody BomApplicationService.Selection request) {return service.bind(workspace.getWorkspace(),request);}
}
