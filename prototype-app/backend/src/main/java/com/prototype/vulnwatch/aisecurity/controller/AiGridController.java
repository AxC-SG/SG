package com.prototype.vulnwatch.aisecurity.controller;

import com.prototype.vulnwatch.aisecurity.service.AiGridApiService;
import com.prototype.vulnwatch.aisecurity.service.AiGridCapabilityService;
import com.prototype.vulnwatch.aisecurity.service.AiGridHealthCheckService;
import com.prototype.vulnwatch.aisecurity.service.AiGridOwnerAssignmentService;
import com.prototype.vulnwatch.aisecurity.service.AiGridPolicyPortfolioService;
import com.prototype.vulnwatch.aisecurity.service.AiGridPolicySwitchService;
import com.prototype.vulnwatch.aisecurity.service.AiGridManifestApprovalService;
import com.prototype.vulnwatch.aisecurity.service.AiGridRuntimeTelemetryReadinessService;
import com.prototype.vulnwatch.aisecurity.service.AiExposureIntelligenceService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityAccessService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService.PolicyConfigurationResponse;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService.PolicyScopeConditionResponse;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.security.SensitiveTenantAction;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AiGridController {
    private final WorkspaceService workspaces;
    private final RequestActorService actors;
    private final AiSecurityAccessService access;
    private final AiGridApiService api;
    private final AiExposureIntelligenceService intelligence;
    private final ObjectProvider<AiGridCapabilityService> capabilities;
    private final ObjectProvider<AiSecurityApiService> policyCompatibility;
    private final AiGridPolicyPortfolioService policyPortfolio;
    private final AiGridPolicySwitchService policySwitch;
    private final ObjectProvider<AiGridManifestApprovalService> manifestApprovals;
    private final ObjectProvider<AiGridRuntimeTelemetryReadinessService> runtimeTelemetryReadiness;
    private final ObjectProvider<AiGridOwnerAssignmentService> ownerAssignments;
    private final ObjectProvider<AiGridHealthCheckService> healthChecks;

    public AiGridController(WorkspaceService workspaces, RequestActorService actors,
                            AiSecurityAccessService access, AiGridApiService api,
                            AiExposureIntelligenceService intelligence,
                            ObjectProvider<AiGridCapabilityService> capabilities,
                            ObjectProvider<AiSecurityApiService> policyCompatibility,
                            AiGridPolicyPortfolioService policyPortfolio,
                            AiGridPolicySwitchService policySwitch,
                            ObjectProvider<AiGridManifestApprovalService> manifestApprovals,
                            ObjectProvider<AiGridRuntimeTelemetryReadinessService> runtimeTelemetryReadiness,
                            ObjectProvider<AiGridOwnerAssignmentService> ownerAssignments,
                            ObjectProvider<AiGridHealthCheckService> healthChecks) {
        this.workspaces = workspaces;
        this.actors = actors;
        this.access = access;
        this.api = api;
        this.intelligence = intelligence;
        this.capabilities = capabilities;
        this.policyCompatibility = policyCompatibility;
        this.policyPortfolio = policyPortfolio;
        this.policySwitch = policySwitch;
        this.manifestApprovals = manifestApprovals;
        this.runtimeTelemetryReadiness = runtimeTelemetryReadiness;
        this.ownerAssignments = ownerAssignments;
        this.healthChecks = healthChecks;
    }

    @GetMapping("/ai-systems")
    public AiGridApiService.SystemPage systems(@RequestParam(required = false) String cursor,
                                               @RequestParam(defaultValue = "50") int limit) {
        return api.systems(tenant(), cursor, limit);
    }
    @GetMapping("/ai-systems/{id}") public AiGridApiService.SystemDetail system(@PathVariable UUID id) { return api.system(tenant(), id); }
    @GetMapping("/ai-systems/{id}/facts")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST','READ_ONLY_AUDITOR')")
    public List<AiGridApiService.FactView> facts(@PathVariable UUID id) { return api.systemFacts(tenant(), id); }
    @GetMapping("/ai-systems/{id}/graph")
    public List<AiGridApiService.GraphEdge> graph(@PathVariable UUID id) { return api.systemGraph(tenant(), id); }
    @GetMapping("/ai-systems/{id}/lineage")
    public List<AiGridApiService.SystemLineage> lineage(@PathVariable UUID id) { return api.systemLineage(tenant(), id); }
    @GetMapping("/ai-systems/{id}/findings")
    public List<AiGridApiService.SystemFinding> systemFindings(@PathVariable UUID id) {
        return api.systemFindings(tenant(), id);
    }
    @PostMapping("/ai-systems/{id}/memberships")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public RevisionResponse membership(@PathVariable UUID id, @RequestBody MembershipRequest request) {
        int revision = api.reviseMembership(tenant(), id, request.artifactId(), request.decision(),
                actors.currentActor().userId(), request.reason(), request.lineageType(), request.relatedSystems());
        return new RevisionResponse(revision);
    }
    @PostMapping("/ai-artifacts/{id}/host-context")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public com.prototype.vulnwatch.aisecurity.service.AiGridHostContextService.HostFact hostContext(
            @PathVariable UUID id,
            @RequestBody com.prototype.vulnwatch.aisecurity.service.AiGridHostContextService.AnalystFactInput request) {
        return api.addHostContext(tenant(), id, request);
    }
    @GetMapping("/ai-exposures")
    public AiGridApiService.ExposurePage exposures(
            @RequestParam(required = false) String cursor,
            @RequestParam(defaultValue = "50") int limit) {
        return api.exposures(tenant(), cursor, limit);
    }
    @GetMapping("/ai-exposures/{id}")
    public AiGridApiService.ExposureDetail exposure(@PathVariable UUID id) { return api.exposure(tenant(), id); }
    @GetMapping("/ai-overview")
    public AiExposureIntelligenceService.Overview overview() { return intelligence.overview(tenant()); }
    @GetMapping("/ai-exposure-priorities")
    public List<AiExposureIntelligenceService.ExposurePriority> exposurePriorities() {
        return intelligence.priorities(tenant());
    }
    @GetMapping("/ai-health-problems")
    public List<AiGridHealthCheckService.HealthProblem> healthProblems() {
        return healthChecks.getObject().problems(tenant());
    }

    @GetMapping("/ai-action-queue")
    public List<AiExposureIntelligenceService.ActionQueueItem> actionQueue() { return intelligence.actionQueue(tenant()); }
    @GetMapping("/ai-assets/{id}/posture")
    public AiExposureIntelligenceService.AssetPosture posture(@PathVariable UUID id) {
        return intelligence.posture(tenant(), id);
    }
    @GetMapping("/ai-changes")
    public List<AiExposureIntelligenceService.ActivityItem> changes() { return intelligence.recentActivity(tenant()); }
    @PostMapping("/ai-exposures/{id}/disposition")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public void disposition(@PathVariable UUID id, @RequestBody DispositionRequest request) {
        api.dispositionExposure(tenant(), id, request.disposition(), actors.currentActor().userId(), request.reason());
    }
    @GetMapping("/ai-coverage")
    public com.prototype.vulnwatch.aisecurity.service.AiGridCoverageService.Coverage coverage() {
        return api.coverage(tenant());
    }
    @GetMapping("/ai-coverage/details")
    public List<com.prototype.vulnwatch.aisecurity.service.AiGridCoverageService.CoverageItem> coverageDetails() {
        return api.coverageDetails(tenant());
    }
    @GetMapping("/ai-coverage/dimensions")
    public List<com.prototype.vulnwatch.aisecurity.service.AiGridCoverageService.CoverageDimension> coverageDimensions() {
        return api.coverageDimensions(tenant());
    }
    @GetMapping("/ai-framework-coverage")
    public AiGridPolicyPortfolioService.FrameworkCoverage frameworkCoverage(
            @RequestParam String framework,
            @RequestParam String version,
            @RequestParam(required = false) UUID coverageEpochId) {
        return policyPortfolio.frameworkCoverage(tenant(), framework, version, coverageEpochId);
    }
    @GetMapping("/ai-frameworks")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST','READ_ONLY_AUDITOR')")
    public List<AiGridPolicyPortfolioService.FrameworkDefinition> frameworks() {
        return policyPortfolio.frameworks();
    }
    @GetMapping("/ai-approved-manifests")
    public List<AiGridManifestApprovalService.ApprovedManifest> approvedManifests() {
        return manifestApprovals.getObject().manifests(tenant());
    }
    @PutMapping("/ai-approved-manifests/{versionArtifactId}")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN')")
    @SensitiveTenantAction("ai_grid.agent_manifest.approved")
    public AiGridManifestApprovalService.ApprovedManifest approveManifest(
            @PathVariable UUID versionArtifactId,
            @RequestBody AiGridManifestApprovalService.ManifestCommand command) {
        return manifestApprovals.getObject().approveManifest(
                tenant(), versionArtifactId, command, actors.currentActor().userId());
    }
    @PostMapping("/ai-approved-manifests/{versionArtifactId}/revoke")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN')")
    @SensitiveTenantAction("ai_grid.agent_manifest.revoked")
    public void revokeManifest(@PathVariable UUID versionArtifactId) {
        manifestApprovals.getObject().revokeManifest(tenant(), versionArtifactId, actors.currentActor().userId());
    }
    @GetMapping("/ai-component-allowlist")
    public List<AiGridManifestApprovalService.ComponentAllowlistEntry> componentAllowlist() {
        return manifestApprovals.getObject().allowlist(tenant());
    }
    @PutMapping("/ai-component-allowlist")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN')")
    @SensitiveTenantAction("ai_grid.component_allowlist.approved")
    public AiGridManifestApprovalService.ComponentAllowlistEntry approveComponent(
            @RequestBody AiGridManifestApprovalService.ComponentCommand command) {
        return manifestApprovals.getObject().approveComponent(tenant(), command, actors.currentActor().userId());
    }
    @PostMapping("/ai-component-allowlist/{entryId}/revoke")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN')")
    @SensitiveTenantAction("ai_grid.component_allowlist.revoked")
    public void revokeComponent(@PathVariable UUID entryId) {
        manifestApprovals.getObject().revokeComponent(tenant(), entryId, actors.currentActor().userId());
    }
    @GetMapping("/ai-runtime-telemetry-readiness")
    public AiGridRuntimeTelemetryReadinessService.TelemetryReadiness runtimeTelemetryReadiness() {
        com.prototype.vulnwatch.aisecurity.service.AiRuntimeScope.requireInScope();
        return runtimeTelemetryReadiness.getObject().readiness(tenant());
    }
    @GetMapping("/ai-policy-readiness")
    public List<com.prototype.vulnwatch.aisecurity.service.AiGridReadinessService.PolicyReadinessView> policyReadiness() {
        return api.policyReadiness(tenant());
    }
    @GetMapping("/ai-assessment-states/latest")
    public List<AiGridApiService.PolicyAssessmentStateSummary> latestAssessmentStates() {
        return api.latestAssessmentStates(tenant());
    }
    @GetMapping("/ai-connector-capabilities")
    public List<AiGridCapabilityService.CapabilityView> connectorCapabilities() {
        return capabilities.getObject().latest(tenant());
    }
    @GetMapping("/ai-setup-actions")
    public List<com.prototype.vulnwatch.aisecurity.service.AiGridReadinessService.SetupActionView> setupActions() {
        return api.setupActions(tenant());
    }
    @GetMapping("/ai-assessment-runs") public List<AiGridApiService.AssessmentRun> runs() { return api.runs(tenant()); }
    @GetMapping("/ai-assessment-runs/{id}/metrics")
    public com.prototype.vulnwatch.aisecurity.service.AiGridRunMetricsService.RunMetrics runMetrics(
            @PathVariable UUID id) {
        return api.runMetrics(tenant(), id);
    }
    @PostMapping("/ai-assessment-runs/{id}/replay")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public AiGridApiService.AssessmentRun replay(@PathVariable UUID id) { return api.replay(tenant(), id); }
    @PostMapping("/ai-assessments/execute")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public AiGridApiService.PolicyExecutionResult execute(@RequestBody ExecutePoliciesRequest request) {
        return api.executeSelectedPolicies(tenant(), request.policyIds());
    }
    @GetMapping("/ai-assessments/{runId}/status")
    public com.prototype.vulnwatch.aisecurity.service.AiGridAssessmentWorker.ProcessingStatus assessmentStatus(@PathVariable UUID runId) {
        return api.assessmentStatus(tenant(),runId);
    }
    @PostMapping("/ai-assessments/requests/{requestId}/retry")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public void retryAssessment(@PathVariable UUID requestId) { api.replayAssessmentFailure(tenant(),requestId); }
    @GetMapping("/ai-policies/{id}/assessment-status")
    public com.prototype.vulnwatch.aisecurity.service.AiGridAssessmentWorker.ProcessingStatus policyAssessmentStatus(@PathVariable String id) {
        return api.policyAssessmentStatus(tenant(),id);
    }
    @GetMapping("/ai-policies") public List<AiGridApiService.PolicyView> policies() { return api.policies(tenant()); }
    @GetMapping("/ai-policies/{id}")
    public AiSecurityApiService.PolicyResponse policyDetail(@PathVariable String id) {
        return policyCompatibility.getObject().policy(tenant(), id);
    }
    @GetMapping("/ai-policies/{id}/versions")
    public List<AiGridApiService.PolicyView> policyVersions(@PathVariable String id) {
        return api.policyVersions(tenant(), id);
    }
    /** Turning a policy off defers its open findings; turning it on restores exactly those. */
    @PutMapping("/ai-policies/{id}/enabled")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN')")
    @SensitiveTenantAction("ai_grid.policy.switched")
    public AiGridPolicySwitchService.SwitchResult switchPolicy(@PathVariable String id, @RequestBody SwitchRequest request) {
        if (request.enabled() == null) throw new org.springframework.web.server.ResponseStatusException(
                org.springframework.http.HttpStatus.BAD_REQUEST, "enabled is required");
        return policySwitch.setEnabled(tenant(), id, request.enabled(), request.reason(), actors.currentActor().userId());
    }
    @PostMapping("/ai-policies/enable-all")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN')")
    @SensitiveTenantAction("ai_grid.policies.bulk_enabled")
    public AiGridPolicySwitchService.EnableAllResult enableAllPolicies(@RequestBody EnableAllRequest request) {
        return policySwitch.enableAll(tenant(), request.reason(), actors.currentActor().userId());
    }
    @GetMapping("/ai-policies/{id}/configuration")
    public PolicyConfigurationResponse configuration(@PathVariable String id) {
        Tenant tenant = tenant();
        return policyCompatibility.getObject().policyConfiguration(tenant, id);
    }
    @PutMapping("/ai-policies/{id}/scope")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public PolicyConfigurationResponse updateScope(@PathVariable String id, @RequestBody ScopeUpdateRequest request) {
        Tenant tenant = tenant();
        return policyCompatibility.getObject().updatePolicyScope(tenant, id, request.mode(), request.conditionLogic(), request.conditions(), actors.currentActor().userId());
    }
    @PostMapping("/ai-policies/{id}/exceptions")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public PolicyConfigurationResponse addException(@PathVariable String id, @RequestBody ExceptionRequest request) {
        Tenant tenant = tenant();
        return policyCompatibility.getObject().addPolicyException(tenant, id, request.artifactId(), request.override(), request.reason(), actors.currentActor().userId());
    }
    @PostMapping("/ai-policies/{id}/exception-rules")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public PolicyConfigurationResponse addExceptionRule(@PathVariable String id, @RequestBody ExceptionRuleRequest request) {
        Tenant tenant = tenant();
        return policyCompatibility.getObject().addPolicyExceptionRule(
                tenant, id, request.conditionLogic(), request.conditions(), request.override(), request.reason(),
                actors.currentActor().userId());
    }
    @DeleteMapping("/ai-policies/{id}/exceptions/{artifactId}")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public PolicyConfigurationResponse removeException(@PathVariable String id, @PathVariable UUID artifactId) {
        Tenant tenant = tenant();
        return policyCompatibility.getObject().removePolicyException(tenant, id, artifactId, actors.currentActor().userId());
    }
    @PutMapping("/ai-policies/{id}/parameters")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public PolicyConfigurationResponse updateParameters(@PathVariable String id, @RequestBody ParametersUpdateRequest request) {
        Tenant tenant = tenant();
        return policyCompatibility.getObject().updatePolicyParameters(tenant, id, request.parameters(), actors.currentActor().userId());
    }
    @GetMapping("/ai-policies/{id}/assist/explain")
    public AiSecurityApiService.PolicyAssistExplanationResponse explainPolicy(@PathVariable String id) {
        Tenant tenant = tenant();
        return policyCompatibility.getObject().explainPolicy(tenant, id);
    }
    /** Body {@code {teamId, reason}} with an {@code Idempotency-Key} header: a manual assignment on the artifact subject (E5). */
    @PutMapping("/ai-artifacts/{id}/owner")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','SECURITY_ANALYST')")
    public Object confirmOwner(@PathVariable UUID id, @RequestBody OwnerRequest request,
                               @RequestHeader(value = "Idempotency-Key", required = false) String idempotencyKey) {
        Tenant tenant = tenant();
        return ownerAssignments.getObject().putOwner(tenant, id, request.teamId(), request.reason(),
                idempotencyKey, actors.currentActor().userId());
    }

    private Tenant tenant() {
        Tenant tenant = workspaces.getWorkspace();
        access.assertEntitled(tenant);
        return tenant;
    }
    public record SwitchRequest(Boolean enabled, String reason) {}
    public record EnableAllRequest(String reason) {}
    public record ExecutePoliciesRequest(Set<String> policyIds) {}
    public record ScopeUpdateRequest(String mode, String conditionLogic, List<PolicyScopeConditionResponse> conditions) {}
    public record ExceptionRequest(UUID artifactId, String override, String reason) {}
    public record ExceptionRuleRequest(String conditionLogic, List<PolicyScopeConditionResponse> conditions, String override, String reason) {}
    public record ParametersUpdateRequest(Map<String, String> parameters) {}
    public record OwnerRequest(String reason, UUID teamId) {}
    public record MembershipRequest(UUID artifactId, String decision, String reason,
                                    String lineageType, List<UUID> relatedSystems) {}
    public record RevisionResponse(int revision) {}
    public record DispositionRequest(String disposition, String reason) {}
}
