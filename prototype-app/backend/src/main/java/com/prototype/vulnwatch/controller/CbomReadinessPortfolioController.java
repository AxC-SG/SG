package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.service.cbom.CbomReadinessQueryService;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Portfolio PQC readiness (plan B7, B8): the heatmap by group and the burn-down from daily snapshots. */
@RestController
@RequestMapping("/api/bom/cbom/portfolio/readiness")
public class CbomReadinessPortfolioController {

    private final WorkspaceService workspace;
    private final CbomReadinessQueryService queries;

    public CbomReadinessPortfolioController(WorkspaceService workspace, CbomReadinessQueryService queries) {
        this.workspace = workspace;
        this.queries = queries;
    }

    @GetMapping
    @PreAuthorize(CbomPolicyController.READERS)
    public CbomReadinessQueryService.Portfolio portfolio(@RequestParam(defaultValue = "department") String groupBy) {
        return queries.portfolio(workspace.getWorkspace(), groupBy);
    }

    @GetMapping("/trend")
    @PreAuthorize(CbomPolicyController.READERS)
    public List<CbomReadinessQueryService.TrendPoint> trend(@RequestParam(defaultValue = "180") int days) {
        return queries.trend(workspace.getWorkspace(), days);
    }
}
