package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.HostOverviewReadService;
import com.prototype.vulnwatch.service.WorkspaceService;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HostOverviewController {
    private final HostOverviewReadService hosts;
    private final WorkspaceService workspace;

    public HostOverviewController(HostOverviewReadService hosts, WorkspaceService workspace) {
        this.hosts = hosts;
        this.workspace = workspace;
    }

    @GetMapping("/api/assets/hosts/overview")
    public List<HostOverviewReadService.Signal> overview() {
        return hosts.list(workspace.getWorkspace());
    }
}
