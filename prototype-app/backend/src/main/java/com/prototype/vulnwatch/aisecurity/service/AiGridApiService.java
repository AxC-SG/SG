package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.service.AuditEventService;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class AiGridApiService {
    private final NamedParameterJdbcTemplate jdbc;
    private final TenantSchemaExecutionService tenantExecution;
    private final TransactionTemplate transactions;
    private final AiGridAssessmentService assessments;
    private final AiGridOwnershipService ownership;
    private final AiGridRunMetricsService metrics;
    private final AiGridCoverageService coverage;
    private final AiGridReconciliationService reconciliation;
    private final AiGridReadinessService readiness;
    private final AiGridExposureService exposures;
    private final AiGridSystemService systemService;
    private final AiGridHostContextService hostContext;
    private final AuditEventService audit;

    private org.springframework.beans.factory.ObjectProvider<AiGridAssessmentWorker> assessmentWorker;
    @org.springframework.beans.factory.annotation.Autowired
    void configureAssessmentWorker(org.springframework.beans.factory.ObjectProvider<AiGridAssessmentWorker> worker) {
        this.assessmentWorker = worker;
    }

    private org.springframework.beans.factory.ObjectProvider<com.prototype.vulnwatch.service.FindingWorkflowService> findingWorkflow;
    @org.springframework.beans.factory.annotation.Autowired
    void configureFindingWorkflow(
            org.springframework.beans.factory.ObjectProvider<com.prototype.vulnwatch.service.FindingWorkflowService> workflow) {
        this.findingWorkflow = workflow;
    }

    public AiGridApiService(NamedParameterJdbcTemplate jdbc, TenantSchemaExecutionService tenantExecution,
                            TransactionTemplate transactions, AiGridAssessmentService assessments,
                            AiGridOwnershipService ownership, AiGridRunMetricsService metrics,
                            AiGridCoverageService coverage, AiGridReconciliationService reconciliation,
                            AiGridReadinessService readiness, AiGridExposureService exposures,
                            AiGridSystemService systemService, AiGridHostContextService hostContext,
                            AuditEventService audit) {
        this.jdbc = jdbc;
        this.tenantExecution = tenantExecution;
        this.transactions = transactions;
        this.assessments = assessments;
        this.ownership = ownership;
        this.metrics = metrics;
        this.coverage = coverage;
        this.reconciliation = reconciliation;
        this.readiness = readiness;
        this.exposures = exposures;
        this.systemService = systemService;
        this.hostContext = hostContext;
        this.audit = audit;
    }

    public void preflight(Tenant tenant, String policyId, Map<String, Object> proposedParameters) {
        tenantExecution.run(tenant, () -> assessments.preflight(tenant, policyId, proposedParameters));
    }
    public AiGridAssessmentWorker.ProcessingStatus assessmentStatus(Tenant tenant, UUID runId) {
        return assessmentWorker.getObject().status(tenant, runId);
    }
    public AiGridAssessmentWorker.ProcessingStatus policyAssessmentStatus(Tenant tenant,String policyId) {
        return assessmentWorker.getObject().policyStatus(tenant,policyId);
    }
    public void replayAssessmentFailure(Tenant tenant, UUID requestId) {
        assessmentWorker.getObject().replayFailure(tenant, requestId);
    }

    public List<SystemSummary> systems(Tenant tenant) {
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select s.id, s.name, s.status, s.current_revision, s.updated_at,
                       count(m.id) member_count
                  from ai_grid_systems s
                  left join ai_grid_system_revisions r on r.system_id = s.id and r.revision = s.current_revision
                  left join ai_grid_system_memberships m on m.system_revision_id = r.id
                 group by s.id, s.name, s.status, s.current_revision, s.updated_at
                 order by s.updated_at desc, s.id
                """, (rs, n) -> new SystemSummary(rs.getObject("id", UUID.class), rs.getString("name"),
                rs.getString("status"), rs.getInt("current_revision"), rs.getInt("member_count"),
                rs.getTimestamp("updated_at").toInstant())));
    }

    public SystemPage systems(Tenant tenant, String cursor, int requestedLimit) {
        int limit = Math.max(1, Math.min(200, requestedLimit));
        Cursor position = decodeCursor(cursor);
        return tenantExecution.run(tenant, () -> {
            List<SystemSummary> rows = jdbc.query("""
                    select s.id,s.name,s.status,s.current_revision,s.updated_at,count(m.id) member_count
                      from ai_grid_systems s
                      left join ai_grid_system_revisions r on r.system_id=s.id and r.revision=s.current_revision
                      left join ai_grid_system_memberships m on m.system_revision_id=r.id
                     where (cast(:cursorTime as timestamptz) is null
                        or (s.updated_at,s.id)<(cast(:cursorTime as timestamptz),cast(:cursorId as uuid)))
                     group by s.id order by s.updated_at desc,s.id desc limit :limit
                    """, cursorParameters(position, limit),
                    (rs, n) -> new SystemSummary(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                            rs.getInt(4), rs.getInt(6), rs.getTimestamp(5).toInstant()));
            boolean more = rows.size() > limit;
            List<SystemSummary> items = more ? rows.subList(0, limit) : rows;
            SystemSummary last = items.isEmpty() ? null : items.get(items.size() - 1);
            return new SystemPage(List.copyOf(items), more ? encodeCursor(last.updatedAt(), last.id()) : null);
        });
    }

    public SystemDetail system(Tenant tenant, UUID systemId) {
        return tenantExecution.run(tenant, () -> {
            List<SystemSummary> systems = jdbc.query("""
                    select s.id, s.name, s.status, s.current_revision, s.updated_at,
                           count(m.id) member_count
                      from ai_grid_systems s
                      left join ai_grid_system_revisions r on r.system_id = s.id and r.revision = s.current_revision
                      left join ai_grid_system_memberships m on m.system_revision_id = r.id
                     where s.id = :id group by s.id, s.name, s.status, s.current_revision, s.updated_at
                    """, Map.of("id", systemId), (rs, n) -> new SystemSummary(rs.getObject("id", UUID.class),
                    rs.getString("name"), rs.getString("status"), rs.getInt("current_revision"),
                    rs.getInt("member_count"), rs.getTimestamp("updated_at").toInstant()));
            if (systems.isEmpty()) throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.NOT_FOUND, "AI system not found");
            List<SystemMember> members = jdbc.query("""
                    select a.id, a.artifact_type, a.name, a.provider, a.provider_resource_id,
                           m.confidence, m.confidence_method
                      from ai_grid_systems s
                      join ai_grid_system_revisions r on r.system_id = s.id and r.revision = s.current_revision
                      join ai_grid_system_memberships m on m.system_revision_id = r.id
                      join ai_security_artifacts a on a.id = m.artifact_id
                     where s.id = :id order by a.artifact_type, a.name
                    """, Map.of("id", systemId), (rs, n) -> new SystemMember(rs.getObject("id", UUID.class),
                    rs.getString("artifact_type"), rs.getString("name"), rs.getString("provider"),
                    rs.getString("provider_resource_id"), rs.getDouble("confidence"), rs.getString("confidence_method")));
            return new SystemDetail(systems.get(0), members);
        });
    }

    public List<FactView> systemFacts(Tenant tenant, UUID systemId) {
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select f.id, f.artifact_id, f.fact_key, f.value_json::text, f.state, f.provenance,
                       f.evidence_class, f.observed_at, f.fact_schema_version
                  from ai_grid_systems s
                  join ai_grid_system_revisions r on r.system_id = s.id and r.revision = s.current_revision
                  join ai_grid_system_memberships m on m.system_revision_id = r.id
                  join ai_grid_facts f on f.artifact_id = m.artifact_id
                 where s.id = :id and not exists (
                     select 1 from ai_grid_facts newer where newer.artifact_id = f.artifact_id
                       and newer.fact_key = f.fact_key and newer.observed_at > f.observed_at)
                 order by f.fact_key
                """, Map.of("id", systemId), (rs, n) -> new FactView(rs.getObject("id", UUID.class),
                rs.getObject("artifact_id", UUID.class), rs.getString("fact_key"), rs.getString("value_json"),
                rs.getString("state"), rs.getString("provenance"), rs.getString("evidence_class"),
                rs.getTimestamp("observed_at").toInstant(), rs.getString("fact_schema_version"))));
    }

    public AiGridCoverageService.Coverage coverage(Tenant tenant) { return coverage.coverage(tenant); }

    public List<AiGridCoverageService.CoverageItem> coverageDetails(Tenant tenant) {
        return coverage.details(tenant);
    }

    public List<AiGridCoverageService.CoverageDimension> coverageDimensions(Tenant tenant) {
        return coverage.dimensions(tenant);
    }

    public List<AiGridReadinessService.PolicyReadinessView> policyReadiness(Tenant tenant) {
        return readiness.latestReadiness(tenant);
    }

    public List<PolicyAssessmentStateSummary> latestAssessmentStates(Tenant tenant) {
        return tenantExecution.run(tenant, () -> {
            record StateRow(String policyId, String policyVersion, String decision, String reasonCode) {}
            record PolicyKey(String policyId, String policyVersion) {}
            List<StateRow> rows = jdbc.query("""
                    with policy_runs as (
                        select policy_id, policy_version, run_id, max(evaluated_at) evaluated_at
                          from ai_grid_assessments
                         where subject_type <> 'EXECUTION' and policy_id not like 'AGCF-RT-%%'
                         group by policy_id, policy_version, run_id
                    ), latest_runs as (
                        select policy_id, policy_version, run_id,
                               row_number() over (partition by policy_id, policy_version
                                                  order by evaluated_at desc, run_id desc) position
                          from policy_runs
                    )
                    select a.policy_id, a.policy_version, a.decision, a.reason_code
                      from ai_grid_assessments a
                      join latest_runs r on r.policy_id = a.policy_id
                                        and r.policy_version = a.policy_version
                                        and r.run_id = a.run_id
                                        and r.position = 1
                     order by a.policy_id, a.policy_version, a.id
                    """, (rs, n) -> new StateRow(rs.getString("policy_id"), rs.getString("policy_version"),
                    rs.getString("decision"), rs.getString("reason_code")));
            Map<PolicyKey, long[]> counts = new java.util.LinkedHashMap<>();
            for (StateRow row : rows) {
                PolicyKey key = new PolicyKey(row.policyId(), row.policyVersion());
                long[] stateCounts = counts.computeIfAbsent(key, ignored -> new long[4]);
                switch (AiGridFindingService.AssessmentResult.deriveAssessmentState(row.decision(), row.reasonCode())) {
                    case "PASS" -> stateCounts[0]++;
                    case "FAIL" -> stateCounts[1]++;
                    case "UNKNOWN" -> stateCounts[2]++;
                    default -> stateCounts[3]++;
                }
            }
            // A rule with nothing to check says so instead of showing old results or a blank. A cloud that was never
            // scanned is left out, because nothing is known about it yet. Older rules name their cloud only in their ID.
            java.util.Set<PolicyKey> unmatched = new java.util.LinkedHashSet<>(jdbc.query("""
                    select p.policy_id, p.version from %s p
                     where (p.evaluation_mode is null or p.evaluation_mode = 'ARTIFACT_FACTS')
                       and exists (select 1 from ai_security_artifacts scanned where scanned.provider = coalesce(nullif(p.provider, ''), split_part(p.policy_id, '_', 1)))
                       and not exists (
                           select 1 from ai_security_artifacts a
                            where a.active and a.provider = coalesce(nullif(p.provider, ''), split_part(p.policy_id, '_', 1))
                              and (jsonb_array_length(p.artifact_types_json) = 0
                                   or jsonb_exists(p.artifact_types_json, a.artifact_type))
                              and (jsonb_array_length(p.native_kinds_json) = 0
                                   or jsonb_exists(p.native_kinds_json, a.native_kind)))
                     order by p.policy_id
                    """.formatted(AiGridPolicyResolution.versions(":tenantId")), Map.of("tenantId", tenant.getId().toString()),
                    (rs, n) -> new PolicyKey(rs.getString(1), rs.getString(2))));
            List<PolicyAssessmentStateSummary> result = new java.util.ArrayList<>();
            counts.forEach((key, value) -> {
                if (!unmatched.contains(key)) result.add(new PolicyAssessmentStateSummary(key.policyId(),
                        key.policyVersion(), value[0], value[1], value[2], value[3], false));
            });
            unmatched.forEach(key -> result.add(new PolicyAssessmentStateSummary(key.policyId(), key.policyVersion(), 0, 0, 0, 0, true)));
            return List.copyOf(result);
        });
    }

    public List<AiGridReadinessService.SetupActionView> setupActions(Tenant tenant) {
        return readiness.latestSetupActions(tenant);
    }

    public List<AssessmentRun> runs(Tenant tenant) {
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select run_id, min(evaluated_at) started_at, max(evaluated_at) completed_at,
                       count(*) assessments, count(*) filter (where decision = 'NO_DECISION') no_decision
                  from ai_grid_assessments group by run_id order by completed_at desc limit 100
                """, (rs, n) -> new AssessmentRun(rs.getObject("run_id", UUID.class),
                rs.getTimestamp("started_at").toInstant(), rs.getTimestamp("completed_at").toInstant(),
                rs.getLong("assessments"), rs.getLong("no_decision"))).stream()
                .map(run -> run.withProcessing(assessmentWorker.getObject().status(tenant,run.runId()))).toList());
    }

    public AssessmentRun replay(Tenant tenant, UUID runId) {
        return tenantExecution.run(tenant, () -> transactions.execute(status -> {
            Integer exists = jdbc.queryForObject("select count(*) from ai_grid_snapshot_manifests where run_id = :id",
                    Map.of("id", runId), Integer.class);
            if (exists == null || exists == 0) throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.NOT_FOUND, "Assessment run snapshot not found");
            assessments.evaluateHistorical(tenant, runId);
            exposures.verifyReplay(tenant, runId);
            List<AiGridCoverageService.CoverageItem> runCandidates = coverage.expectedCandidates(runId);
            readiness.compute(tenant, runId, runCandidates);
            metrics.refreshUtilityMetrics(tenant, runId, runCandidates);
            return runsCurrent().stream().filter(run -> run.runId().equals(runId)).findFirst().orElseThrow();
        }));
    }

    public PolicyExecutionResult executeSelectedPolicies(Tenant tenant, Set<String> policyIds) {
        if (policyIds == null || policyIds.isEmpty()) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.BAD_REQUEST, "Select at least one policy");
        }
        UUID runId = tenantExecution.run(tenant, () -> transactions.execute(status -> {
            UUID latest = jdbc.query("""
                    select run_id from ai_security_snapshot_scopes where status='COMPLETE'
                     order by completed_at desc nulls last,run_id desc limit 1
                    """, rs -> rs.next() ? rs.getObject(1, UUID.class) : null);
            if (latest == null) throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.CONFLICT, "No complete AI artifact snapshot is available");
            for (String policyId : policyIds) assessments.preflight(tenant,policyId,null);
            assessmentWorker.getObject().enqueue(tenant,latest,Set.copyOf(policyIds));
            return latest;
        }));
        var state=assessmentWorker.getObject().status(tenant,runId);
        return new PolicyExecutionResult(runId,policyIds.size(),state.evaluatedPolicies(),
                "COMPLETE",state.assessmentStatus(),state.assessedSubjects(),state.failedPolicies(),state.failureSummaries());
    }

    public AiGridRunMetricsService.RunMetrics runMetrics(Tenant tenant, UUID runId) {
        return tenantExecution.run(tenant, () -> {
            AiGridRunMetricsService.RunMetrics result = metrics.metrics(runId);
            if (result == null) throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.NOT_FOUND, "AI assessment run metrics not found");
            return result;
        });
    }

    public List<PolicyView> policies(Tenant tenant) {
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select distinct on (p.policy_id)
                       p.policy_id, p.version, p.name, p.severity, p.lifecycle, p.workflow_class,
                       case when s.configuration_source='TENANT_OVERRIDE' then s.selection else coalesce(d.default_selection,p.default_selection) end selection,
                       p.control_objective_id, p.provider, p.evaluation_mode,
                       p.artifact_types_json::text artifact_types_json,
                       p.native_kinds_json::text native_kinds_json,
                       p.required_resource_families_json::text required_resource_families_json,
                       p.base_evidence_tiers_json::text base_evidence_tiers_json,
                       p.conditional_capabilities_json::text conditional_capabilities_json,
                       p.required_capabilities_json::text required_capabilities_json,
                       platform.ai_grid_registered_framework_mappings(p.framework_mappings_json)::text framework_mappings_json,
                       coalesce(readiness.readiness, 'NOT_EVALUATED') readiness,
                       assessment_totals.failed_artifacts,
                       assessment_totals.total_artifacts
                  from %s p
                  join platform.ai_grid_policy_distribution d on d.policy_id = p.policy_id
                  left join ai_grid_policy_selections s on s.policy_id = p.policy_id
                  left join lateral (
                      select r.readiness from ai_grid_policy_readiness r
                       where r.policy_id = p.policy_id and r.policy_version = p.version
                       order by r.computed_at desc, r.run_id desc limit 1
                  ) readiness on true
                  left join lateral (
                      select count(*) filter (where a.decision = 'FAIL') failed_artifacts,
                             count(*) total_artifacts
                        from ai_grid_assessments a
                       where a.policy_id = p.policy_id
                         and a.policy_version = p.version
                         and a.subject_type = 'ARTIFACT'
                         and a.run_id = (
                             select a_latest.run_id from ai_grid_assessments a_latest
                              where a_latest.policy_id = p.policy_id
                                and a_latest.policy_version = p.version
                                and a_latest.subject_type = 'ARTIFACT'
                              group by a_latest.run_id
                              order by max(a_latest.evaluated_at) desc, a_latest.run_id desc limit 1
                         )
                  ) assessment_totals on true
                 where (p.evaluation_mode is null or p.evaluation_mode not like 'RUNTIME_%%') and p.policy_id not like 'AGCF-RT-%%'
                   and (p.release_family is null or p.release_family in ('AGCF_PHASE_1', 'AGCF_PHASE_2'))
                   and p.lifecycle in ('VALIDATED', 'APPROVED', 'PUBLISHED', 'CANARY')
                   and platform.ai_grid_policy_visible_to_tenant(
                           d.available, d.rollout_stage, d.canary_tenant_ids_json, cast(:tenantId as uuid))
                 order by p.policy_id, p.published_at desc, p.version desc
                """.formatted(AiGridPolicyResolution.versions(":tenantId")), Map.of("tenantId", tenant.getId().toString()), (rs, n) -> new PolicyView(rs.getString("policy_id"), rs.getString("version"),
                rs.getString("name"), rs.getString("severity"), rs.getString("lifecycle"),
                rs.getString("workflow_class"), rs.getString("selection"), rs.getString("control_objective_id"),
                rs.getString("provider"), rs.getString("evaluation_mode"), rs.getString("artifact_types_json"),
                rs.getString("native_kinds_json"), rs.getString("required_resource_families_json"), rs.getString("base_evidence_tiers_json"),
                rs.getString("conditional_capabilities_json"), rs.getString("required_capabilities_json"),
                rs.getString("framework_mappings_json"), rs.getString("readiness"),
                rs.getLong("failed_artifacts"), rs.getLong("total_artifacts"))));
    }

    public List<PolicyView> policyVersions(Tenant tenant, String policyId) {
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select p.policy_id, p.version, p.name, p.severity, p.lifecycle, p.workflow_class,
                       case when s.configuration_source='TENANT_OVERRIDE' then s.selection else coalesce(d.default_selection,p.default_selection) end selection,
                       p.control_objective_id, p.provider, p.evaluation_mode,
                       p.artifact_types_json::text artifact_types_json,
                       p.native_kinds_json::text native_kinds_json,
                       p.required_resource_families_json::text required_resource_families_json,
                       p.base_evidence_tiers_json::text base_evidence_tiers_json,
                       p.conditional_capabilities_json::text conditional_capabilities_json,
                       p.required_capabilities_json::text required_capabilities_json,
                       platform.ai_grid_registered_framework_mappings(p.framework_mappings_json)::text framework_mappings_json
                  from platform.ai_grid_policy_versions p
                  left join platform.ai_grid_policy_distribution d on d.policy_id=p.policy_id
                  left join ai_grid_policy_selections s on s.policy_id = p.policy_id
                 where p.policy_id = :policyId and p.evaluation_mode not like 'RUNTIME_%%' and p.policy_id not like 'AGCF-RT-%%'
                   and p.release_family = 'AGCF_PHASE_1'
                   and p.lifecycle in ('PUBLISHED', 'CANARY', 'RETIRED')
                 order by p.published_at desc nulls last, p.version desc
                """, Map.of("policyId", policyId), (rs, n) -> new PolicyView(rs.getString("policy_id"),
                rs.getString("version"), rs.getString("name"), rs.getString("severity"),
                rs.getString("lifecycle"), rs.getString("workflow_class"), rs.getString("selection"),
                rs.getString("control_objective_id"), rs.getString("provider"), rs.getString("evaluation_mode"),
                rs.getString("artifact_types_json"), rs.getString("native_kinds_json"), rs.getString("required_resource_families_json"),
                rs.getString("base_evidence_tiers_json"), rs.getString("conditional_capabilities_json"),
                rs.getString("required_capabilities_json"), rs.getString("framework_mappings_json"),
                "NOT_EVALUATED", 0L, 0L)));
    }

    public void updateSelection(Tenant tenant, String policyId, String selection, String actor, String reason) {
        if (AiRuntimeScope.runtimePolicy(policyId, null)) AiRuntimeScope.requireInScope();
        if (!List.of("REQUIRED", "ENABLED", "PREVIEW", "DISABLED").contains(selection))
            throw new IllegalArgumentException("Invalid AI policy selection");
        preflight(tenant, policyId, null);
        tenantExecution.run(tenant, () -> transactions.executeWithoutResult(status -> {
            assessments.lockTenant(tenant);
            List<String> defaults = jdbc.query("""
                    select d.default_selection from platform.ai_grid_policy_distribution d
                     where d.policy_id = :id
                       and platform.ai_grid_policy_visible_to_tenant(
                               d.available, d.rollout_stage, d.canary_tenant_ids_json, cast(:tenantId as uuid))
                       and exists (select 1 from platform.ai_grid_policy_versions p
                                    where p.policy_id=d.policy_id
                                      and p.lifecycle in ('VALIDATED','APPROVED','CANARY','PUBLISHED'))
                    """, Map.of("id", policyId, "tenantId", tenant.getId().toString()), (rs, n) -> rs.getString(1));
            if (defaults.isEmpty()) {
                throw new org.springframework.web.server.ResponseStatusException(
                        org.springframework.http.HttpStatus.NOT_FOUND, "Distributed AI policy not found");
            }
            if ("REQUIRED".equals(defaults.get(0)) && !"REQUIRED".equals(selection)) {
                throw new org.springframework.web.server.ResponseStatusException(
                        org.springframework.http.HttpStatus.FORBIDDEN, "Required AI policies cannot be disabled or downgraded");
            }
            List<String> current = jdbc.query("select selection from ai_grid_policy_selections where policy_id = :id",
                    Map.of("id", policyId), (rs, n) -> rs.getString(1));
            jdbc.update("""
                    insert into ai_grid_policy_selections
                        (policy_id, tenant_id, selection, updated_by, reason, configuration_source, tenant_configured_at)
                    values (:policyId, :tenantId, :selection, :actor, :reason, 'TENANT_OVERRIDE', now())
                    on conflict (policy_id) do update set selection = excluded.selection,
                        updated_by = excluded.updated_by, reason = excluded.reason, updated_at = now(),
                        configuration_source = 'TENANT_OVERRIDE', tenant_configured_at = now()
                    """, new MapSqlParameterSource().addValue("policyId", policyId).addValue("tenantId", tenant.getId())
                    .addValue("selection", selection).addValue("actor", actor).addValue("reason", reason));
            jdbc.update("""
                    insert into ai_grid_policy_selection_history
                        (id, tenant_id, policy_id, previous_selection, selection, actor, reason)
                    values (:id, :tenantId, :policyId, :previous, :selection, :actor, :reason)
                    """, new MapSqlParameterSource().addValue("id", UUID.randomUUID()).addValue("tenantId", tenant.getId())
                    .addValue("policyId", policyId).addValue("previous", current.isEmpty() ? null : current.get(0))
                    .addValue("selection", selection).addValue("actor", actor).addValue("reason", reason));
            AiGridCoverageService.CurrentState currentCoverage = coverage.currentState();
            if ("DISABLED".equals(selection) || "PREVIEW".equals(selection)) {
                // Withdrawal does not require fresh evidence or a working unrelated policy.
                assessments.withdrawPolicy(tenant,policyId);
            }
            UUID reassessmentRun=currentCoverage==null ? jdbc.query("select run_id from ai_security_snapshot_scopes where status='COMPLETE' order by completed_at desc nulls last,run_id desc limit 1",
                    rs -> rs.next() ? rs.getObject(1,UUID.class) : null) : currentCoverage.triggerRunId();
            if (reassessmentRun!=null) assessmentWorker.getObject().enqueue(tenant,reassessmentRun,Set.of(policyId));
        }));
    }

    /**
     * Enables every policy package currently distributed to the tenant. Platform-required
     * policies remain REQUIRED; every other visible AGCF policy becomes ENABLED.
     */
    public BulkPolicySelectionResult enableAllDistributedPolicies(
            Tenant tenant,
            String actor,
            String reason
    ) {
        return tenantExecution.run(tenant, () -> transactions.execute(status -> {
            assessments.lockTenant(tenant);
            List<DistributedPolicyBaseline> policies = jdbc.query("""
                    select d.policy_id, p.version, d.default_selection
                  from platform.ai_grid_policy_distribution d
                  join %s p on p.policy_id=d.policy_id
                     where platform.ai_grid_policy_visible_to_tenant(
                               d.available, d.rollout_stage, d.canary_tenant_ids_json,
                               cast(:tenantId as uuid))
                     order by d.policy_id
                    """.formatted(AiGridPolicyResolution.versions(":tenantId")), Map.of("tenantId", tenant.getId().toString()), (rs, row) ->
                    new DistributedPolicyBaseline(
                            rs.getString("policy_id"),
                            rs.getString("version"),
                            rs.getString("default_selection")));

            for (DistributedPolicyBaseline policy : policies) assessments.preflight(tenant,policy.policyId(),null);
            int changed = 0;
            int required = 0;
            for (DistributedPolicyBaseline policy : policies) {
                String selection = "REQUIRED".equals(policy.platformDefault()) ? "REQUIRED" : "ENABLED";
                if ("REQUIRED".equals(selection)) required++;
                List<String> current = jdbc.query(
                        "select selection from ai_grid_policy_selections where policy_id = :id and configuration_source='TENANT_OVERRIDE'",
                        Map.of("id", policy.policyId()), (rs, row) -> rs.getString(1));
                String previous = current.isEmpty() ? null : current.get(0);
                String effectivePrevious = previous == null ? policy.platformDefault() : previous;
                if (!selection.equals(effectivePrevious)) {
                    jdbc.update("""
                        insert into ai_grid_policy_selections
                            (policy_id, tenant_id, selection, updated_by, reason,
                             platform_policy_version, platform_default_selection,
                             configuration_source, tenant_configured_at)
                        values (:policyId, :tenantId, :selection, :actor, :reason,
                                :version, :platformDefault, 'TENANT_OVERRIDE', now())
                        on conflict (policy_id) do update set
                            selection = excluded.selection,
                            updated_by = excluded.updated_by,
                            reason = excluded.reason,
                            updated_at = now(),
                            platform_policy_version = excluded.platform_policy_version,
                            platform_default_selection = excluded.platform_default_selection,
                            configuration_source = 'TENANT_OVERRIDE',
                            tenant_configured_at = now()
                        """, new MapSqlParameterSource()
                        .addValue("policyId", policy.policyId())
                        .addValue("tenantId", tenant.getId())
                        .addValue("selection", selection)
                        .addValue("actor", actor)
                        .addValue("reason", reason)
                        .addValue("version", policy.version())
                        .addValue("platformDefault", policy.platformDefault()));
                    changed++;
                    jdbc.update("""
                            insert into ai_grid_policy_selection_history
                                (id, tenant_id, policy_id, previous_selection, selection, actor, reason)
                            values (:id, :tenantId, :policyId, :previous, :selection, :actor, :reason)
                            """, new MapSqlParameterSource()
                            .addValue("id", UUID.randomUUID())
                            .addValue("tenantId", tenant.getId())
                            .addValue("policyId", policy.policyId())
                            .addValue("previous", previous)
                            .addValue("selection", selection)
                            .addValue("actor", actor)
                            .addValue("reason", reason));
                }
            }
            AiGridCoverageService.CurrentState currentCoverage = coverage.currentState();

            audit.record("ai_grid.policies.bulk_enabled", "tenant", tenant.getId().toString(),
                    "{\"distributedPolicies\":" + policies.size() + ",\"changedPolicies\":" + changed + "}");
            UUID latestRun = jdbc.query("select run_id from ai_security_snapshot_scopes where status='COMPLETE' order by completed_at desc nulls last,run_id desc limit 1",
                    rs -> rs.next() ? rs.getObject(1,UUID.class) : null);
            if (latestRun != null) assessmentWorker.getObject().enqueue(tenant,latestRun,
                    policies.stream().map(DistributedPolicyBaseline::policyId).collect(java.util.stream.Collectors.toSet()));
            return new BulkPolicySelectionResult(policies.size(), changed, policies.size() - required, required);
        }));
    }

    public List<SystemLineage> systemLineage(Tenant tenant, UUID systemId) {
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select e.id,e.event_type,e.run_id,e.rationale,e.actor,e.created_at,p.participant_role
                  from ai_grid_system_lineage_events e join ai_grid_system_lineage_participants p on p.event_id=e.id
                 where p.system_id=:id order by e.created_at desc,e.id
                """, Map.of("id", systemId), (rs, n) -> new SystemLineage(rs.getObject(1, UUID.class),
                rs.getString(2), rs.getObject(3, UUID.class), rs.getString(4), rs.getString(5),
                rs.getTimestamp(6).toInstant(), rs.getString(7))));
    }

    public List<GraphEdge> systemGraph(Tenant tenant, UUID systemId) {
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select rel.id,rel.source_artifact_id,rel.target_artifact_id,rel.relationship_type,
                       rel.valid_from,rel.valid_until
                  from ai_grid_systems s join ai_grid_system_revisions r
                    on r.system_id=s.id and r.revision=s.current_revision
                  join ai_grid_system_memberships src on src.system_revision_id=r.id
                  join ai_grid_current_coverage_state state on true
                  join ai_grid_current_coverage_artifacts current_src
                    on current_src.epoch_id=state.epoch_id and current_src.artifact_id=src.artifact_id
                  join ai_grid_relationship_snapshots rel on rel.run_id=current_src.source_run_id
                    and rel.source_artifact_id=src.artifact_id
                  join ai_grid_system_memberships dst on dst.system_revision_id=r.id and dst.artifact_id=rel.target_artifact_id
                 where s.id=:id and rel.valid_from<=state.materialized_at
                   and (rel.valid_until is null or rel.valid_until>=state.materialized_at)
                 order by rel.source_artifact_id,rel.relationship_type,rel.target_artifact_id
                """, Map.of("id", systemId), (rs, n) -> new GraphEdge(rs.getObject(1, UUID.class),
                rs.getObject(2, UUID.class), rs.getObject(3, UUID.class), rs.getString(4),
                rs.getTimestamp(5).toInstant(), rs.getTimestamp(6) == null ? null : rs.getTimestamp(6).toInstant())));
    }

    private AiOwnershipReadService owners;

    /** F1: system finding rows show the canonical owner team. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setOwners(AiOwnershipReadService value) { this.owners = value; }

    public List<SystemFinding> systemFindings(Tenant tenant, UUID systemId) {
        return tenantExecution.run(tenant, () -> withCanonicalOwners(systemFindingRows(systemId)));
    }

    private List<SystemFinding> withCanonicalOwners(List<SystemFinding> rows) {
        if (owners == null || rows.isEmpty()) return rows;
        Map<UUID, String> labels = owners.findingOwnerLabels(rows.stream().map(SystemFinding::id).toList());
        if (labels.isEmpty()) return rows;
        return rows.stream().map(row -> new SystemFinding(row.id(), row.findingKind(), row.title(), row.severity(), row.status(),
                labels.get(row.id()), row.dueAt(), row.lastObservedAt())).toList();
    }

    private List<SystemFinding> systemFindingRows(UUID systemId) {
        return jdbc.query("""
                select distinct f.id,f.finding_kind,f.title,f.severity_override,f.status,
                       f.due_at,f.last_observed_at
                  from findings f join finding_subjects fs on fs.finding_id=f.id
                 where (fs.subject_type='AI_SYSTEM' and fs.subject_id=:id)
                    or (fs.subject_type='ARTIFACT' and fs.subject_id in (
                        select m.artifact_id from ai_grid_systems s join ai_grid_system_revisions r
                          on r.system_id=s.id and r.revision=s.current_revision
                        join ai_grid_system_memberships m on m.system_revision_id=r.id where s.id=:id))
                 order by f.last_observed_at desc,f.id
                """, Map.of("id", systemId), (rs, n) -> new SystemFinding(rs.getObject(1, UUID.class),
                rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), null,
                rs.getTimestamp(6) == null ? null : rs.getTimestamp(6).toInstant(), rs.getTimestamp(7).toInstant()));
    }

    public int reviseMembership(Tenant tenant, UUID systemId, UUID artifactId, String decision,
                                String actor, String reason, String lineageType, List<UUID> relatedSystems) {
        return tenantExecution.run(tenant, () -> transactions.execute(status -> systemService.reviseMembership(
                tenant, systemId, artifactId, decision, actor, reason, lineageType, relatedSystems)));
    }

    public AiGridHostContextService.HostFact addHostContext(Tenant tenant, UUID artifactId,
                                                             AiGridHostContextService.AnalystFactInput input) {
        return tenantExecution.run(tenant, () -> transactions.execute(status -> {
            AiGridHostContextService.HostFact fact = hostContext.attest(tenant, artifactId, input);
            AiGridCoverageService.CurrentState current = coverage.currentState();
            if (current != null) {
                UUID epochId = coverage.refreshCurrent(tenant, current.triggerRunId());
                systemService.deriveForCurrentEpoch(tenant, epochId, current.triggerRunId());
                exposures.correlateCurrentEpoch(tenant, epochId, current.triggerRunId(), Set.of(artifactId));
            }
            return fact;
        }));
    }

    public List<AiGridHostContextService.HostFact> ingestTrustedEvidence(
            Tenant tenant, String producerId, List<TrustedEvidenceItem> items) {
        if (items == null || items.isEmpty() || items.size() > 500)
            throw new IllegalArgumentException("Trusted evidence batch must contain 1-500 facts");
        return tenantExecution.run(tenant, () -> transactions.execute(status -> {
            List<AiGridHostContextService.HostFact> facts = items.stream()
                    .map(item -> hostContext.ingestTrusted(tenant, item.artifactId(), producerId, item.fact()))
                    .toList();
            AiGridCoverageService.CurrentState current = coverage.currentState();
            if (current != null) {
                UUID epochId = coverage.refreshCurrent(tenant, current.triggerRunId());
                systemService.deriveForCurrentEpoch(tenant, epochId, current.triggerRunId());
                Set<UUID> changed = items.stream().map(TrustedEvidenceItem::artifactId).collect(java.util.stream.Collectors.toSet());
                exposures.correlateCurrentEpoch(tenant, epochId, current.triggerRunId(), changed);
            }
            return facts;
        }));
    }

    public ExposurePage exposures(Tenant tenant, String cursor, int requestedLimit) {
        int limit = Math.max(1, Math.min(200, requestedLimit));
        Cursor position = decodeCursor(cursor);
        return tenantExecution.run(tenant, () -> {
            List<ExposureSummary> rows = jdbc.query("""
                select p.id,p.correlation_id,p.correlation_version,p.title,p.severity,p.state,p.status,
                       p.confidence,p.root_cause_artifact_id,p.first_observed_at,p.last_observed_at,p.finding_id,
                       count(distinct a.system_id) filter (where a.system_id is not null) affected_systems,
                       p.impact,p.root_cause,p.breakpoint,p.confidence_method
                  from ai_grid_exposure_paths p left join ai_grid_exposure_associations a on a.exposure_path_id=p.id
                 where (cast(:cursorTime as timestamptz) is null
                    or (p.last_observed_at,p.id)<(cast(:cursorTime as timestamptz),cast(:cursorId as uuid)))
                 group by p.id order by p.last_observed_at desc,p.id desc limit :limit
                """, cursorParameters(position, limit),
                    (rs, n) -> new ExposureSummary(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getString(5), rs.getString(6), rs.getString(7), rs.getDouble(8),
                rs.getObject(9, UUID.class), rs.getTimestamp(10).toInstant(), rs.getTimestamp(11).toInstant(),
                rs.getObject(12, UUID.class), rs.getInt(13), rs.getString(14), rs.getString(15),
                rs.getString(16), rs.getString(17)));
            boolean more = rows.size() > limit;
            List<ExposureSummary> items = more ? rows.subList(0, limit) : rows;
            ExposureSummary last = items.isEmpty() ? null : items.get(items.size() - 1);
            return new ExposurePage(List.copyOf(items), more ? encodeCursor(last.lastObservedAt(), last.id()) : null);
        });
    }

    public ExposureDetail exposure(Tenant tenant, UUID exposureId) {
        return tenantExecution.run(tenant, () -> {
            List<ExposureSummary> summaries = jdbc.query("""
                    select p.id,p.correlation_id,p.correlation_version,p.title,p.severity,p.state,p.status,
                           p.confidence,p.root_cause_artifact_id,p.first_observed_at,p.last_observed_at,p.finding_id,
                           count(distinct a.system_id) filter (where a.system_id is not null),
                           p.impact,p.root_cause,p.breakpoint,p.confidence_method
                      from ai_grid_exposure_paths p left join ai_grid_exposure_associations a on a.exposure_path_id=p.id
                     where p.id=:id group by p.id
                    """, Map.of("id", exposureId), (rs, n) -> new ExposureSummary(rs.getObject(1, UUID.class),
                    rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), rs.getString(6),
                    rs.getString(7), rs.getDouble(8), rs.getObject(9, UUID.class), rs.getTimestamp(10).toInstant(),
                    rs.getTimestamp(11).toInstant(), rs.getObject(12, UUID.class), rs.getInt(13),
                    rs.getString(14), rs.getString(15), rs.getString(16), rs.getString(17)));
            if (summaries.isEmpty()) throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.NOT_FOUND, "AI exposure not found");
            List<ExposureObservation> observations = jdbc.query("""
                    select id,run_id,state,entry_artifact_id,system_id,path_json::text,evidence_json::text,
                           temporal_valid_from,temporal_valid_until,confidence,observed_at
                      from ai_grid_exposure_observations where exposure_path_id=:id
                     order by observed_at desc,id
                    """, Map.of("id", exposureId), (rs, n) -> new ExposureObservation(rs.getObject(1, UUID.class),
                    rs.getObject(2, UUID.class), rs.getString(3), rs.getObject(4, UUID.class),
                    rs.getObject(5, UUID.class), rs.getString(6), rs.getString(7), rs.getTimestamp(8).toInstant(),
                    rs.getTimestamp(9) == null ? null : rs.getTimestamp(9).toInstant(), rs.getDouble(10),
                    rs.getTimestamp(11).toInstant()));
            List<ExposureAssociation> associations = jdbc.query("""
                    select system_id,artifact_id,association_role from ai_grid_exposure_associations
                     where exposure_path_id=:id order by association_role,system_id,artifact_id
                    """, Map.of("id", exposureId), (rs, n) -> new ExposureAssociation(
                    rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3)));
            return new ExposureDetail(summaries.get(0), observations, associations);
        });
    }

    /**
     * FALSE_POSITIVE is a routing value, not a stored disposition: it applies the canonical FALSE_POSITIVE exception to
     * the exposure's AI_EXPOSURE finding (so the tenant exception policy applies) and records the disposition REJECTED.
     */
    public void dispositionExposure(Tenant tenant, UUID exposureId, String disposition, String actor, String reason) {
        boolean falsePositive = "FALSE_POSITIVE".equals(disposition);
        if (!falsePositive && !List.of("ACCEPTED", "REJECTED", "RISK_ACCEPTED", "NEEDS_EVIDENCE").contains(disposition))
            throw new IllegalArgumentException("Invalid exposure disposition");
        tenantExecution.run(tenant, () -> transactions.executeWithoutResult(status -> {
            List<UUID> findingIds = jdbc.query("select finding_id from ai_grid_exposure_paths where id=:id",
                    Map.of("id", exposureId), (rs, n) -> rs.getObject(1, UUID.class));
            if (findingIds.isEmpty()) throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.NOT_FOUND, "AI exposure not found");
            if (falsePositive) {
                UUID findingId = findingIds.get(0);
                if (findingId == null) throw new org.springframework.web.server.ResponseStatusException(
                        org.springframework.http.HttpStatus.CONFLICT,
                        "The exposure has no finding to mark as a false positive");
                findingWorkflow.getObject().updateWorkflow(findingId,
                        new com.prototype.vulnwatch.dto.FindingWorkflowUpdateRequest("SUPPRESSED", null, null,
                                reason, null, actor, "FALSE_POSITIVE", null, null));
            }
            jdbc.update("""
                    insert into ai_grid_exposure_dispositions
                        (id,tenant_id,exposure_path_id,disposition,reason,actor)
                    values (:id,:tenantId,:exposureId,:disposition,:reason,:actor)
                    """, new MapSqlParameterSource().addValue("id", UUID.randomUUID()).addValue("tenantId", tenant.getId())
                    .addValue("exposureId", exposureId).addValue("disposition", falsePositive ? "REJECTED" : disposition)
                    .addValue("reason", reason).addValue("actor", actor));
        }));
    }

    private void refreshCurrentProjection(Tenant tenant, UUID preferredTriggerRunId) {
        AiGridCoverageService.CurrentState current = coverage.currentState();
        UUID triggerRunId = preferredTriggerRunId != null ? preferredTriggerRunId
                : current == null ? null : current.triggerRunId();
        if (triggerRunId == null) return;
        UUID epochId = coverage.refreshCurrent(tenant, triggerRunId);
        reconciliation.reconcileCurrent(tenant, epochId, triggerRunId);
        readiness.computeCurrent(tenant, epochId, triggerRunId);
    }

    private Cursor decodeCursor(String cursor) {
        if (cursor == null || cursor.isBlank()) return null;
        try {
            String decoded = new String(java.util.Base64.getUrlDecoder().decode(cursor), java.nio.charset.StandardCharsets.UTF_8);
            int separator = decoded.lastIndexOf('|');
            return new Cursor(Instant.parse(decoded.substring(0, separator)), UUID.fromString(decoded.substring(separator + 1)));
        } catch (RuntimeException error) { throw new IllegalArgumentException("Invalid exposure cursor", error); }
    }
    private String encodeCursor(Instant time, UUID id) {
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                (time + "|" + id).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private MapSqlParameterSource cursorParameters(Cursor position, int limit) {
        return new MapSqlParameterSource()
                .addValue("cursorTime", position == null ? null : java.sql.Timestamp.from(position.time()),
                        java.sql.Types.TIMESTAMP)
                .addValue("cursorId", position == null ? null : position.id(), java.sql.Types.OTHER)
                .addValue("limit", limit + 1, java.sql.Types.INTEGER);
    }

    private List<AssessmentRun> runsCurrent() {
        return jdbc.query("""
                select run_id, min(evaluated_at) started_at, max(evaluated_at) completed_at,
                       count(*) assessments, count(*) filter (where decision = 'NO_DECISION') no_decision
                  from ai_grid_assessments group by run_id order by completed_at desc limit 100
                """, (rs, n) -> new AssessmentRun(rs.getObject("run_id", UUID.class),
                rs.getTimestamp("started_at").toInstant(), rs.getTimestamp("completed_at").toInstant(),
                rs.getLong("assessments"), rs.getLong("no_decision")));
    }

    public record SystemSummary(UUID id, String name, String status, int revision, int memberCount, Instant updatedAt) {}
    public record SystemPage(List<SystemSummary> items, String nextCursor) {}
    public record SystemMember(UUID id, String artifactType, String name, String provider,
                               String providerResourceId, double confidence, String confidenceMethod) {}
    public record SystemDetail(SystemSummary system, List<SystemMember> members) {}
    public record FactView(UUID id, UUID artifactId, String factKey, String valueJson, String state,
                           String provenance, String evidenceClass, Instant observedAt, String schemaVersion) {}
    public record AssessmentRun(UUID runId, Instant startedAt, Instant completedAt,
                                long assessments, long noDecision,String collectionStatus,String assessmentStatus,
                                int assessedSubjects,int failedPolicies,List<AiGridAssessmentService.PolicyFailure> failureSummaries) {
        AssessmentRun(UUID runId,Instant startedAt,Instant completedAt,long assessments,long noDecision) {
            this(runId,startedAt,completedAt,assessments,noDecision,"COMPLETE","COMPLETE",(int)assessments,0,List.of());
        }
        AssessmentRun withProcessing(AiGridAssessmentWorker.ProcessingStatus status) {
            return new AssessmentRun(runId,startedAt,completedAt,assessments,noDecision,collectionStatus,
                    status.assessmentStatus(),status.assessedSubjects(),status.failedPolicies(),status.failureSummaries());
        }
    }
    public record PolicyExecutionResult(UUID runId, int requestedPolicies, int evaluatedPolicies,
                                        String collectionStatus, String assessmentStatus, int assessedSubjects,
                                        int failedPolicies, List<AiGridAssessmentService.PolicyFailure> failureSummaries) {}
    public record BulkPolicySelectionResult(int distributedPolicies, int changedPolicies,
                                            int enabledPolicies, int requiredPolicies) {}
    public record PolicyAssessmentStateSummary(String policyId, String policyVersion, long pass,
                                               long fail, long unknown, long notAssessed,
                                               boolean noMatchingResource) {}
    public record PolicyView(String policyId, String version, String name, String severity,
                             String lifecycle, String workflowClass, String selection,
                             String controlObjectiveId, String provider, String evaluationMode,
                             String artifactTypesJson, String nativeKindsJson, String requiredResourceFamiliesJson,
                             String baseEvidenceTiersJson, String conditionalCapabilitiesJson,
                             String requiredCapabilitiesJson, String frameworkMappingsJson,
                             String readiness, long failedArtifacts, long totalArtifacts) {}
    public record SystemLineage(UUID eventId, String eventType, UUID runId, String rationale,
                                String actor, Instant createdAt, String participantRole) {}
    public record GraphEdge(UUID id, UUID sourceArtifactId, UUID targetArtifactId, String relationshipType,
                            Instant validFrom, Instant validUntil) {}
    public record SystemFinding(UUID id, String findingKind, String title, String severity, String status,
                                String ownerTeam, Instant dueAt, Instant lastObservedAt) {}
    public record ExposureSummary(UUID id, String correlationId, String correlationVersion, String title,
                                  String severity, String state, String status, double confidence,
                                  UUID rootCauseArtifactId, Instant firstObservedAt, Instant lastObservedAt,
                                  UUID findingId, int affectedSystems, String impact, String rootCause,
                                  String breakpoint, String confidenceMethod) {}
    public record ExposurePage(List<ExposureSummary> items, String nextCursor) {}
    public record TrustedEvidenceItem(UUID artifactId, AiGridHostContextService.TrustedFactInput fact) {}
    public record ExposureObservation(UUID id, UUID runId, String state, UUID entryArtifactId, UUID systemId,
                                      String pathJson, String evidenceJson, Instant validFrom, Instant validUntil,
                                      double confidence, Instant observedAt) {}
    public record ExposureAssociation(UUID systemId, UUID artifactId, String role) {}
    public record ExposureDetail(ExposureSummary exposure, List<ExposureObservation> observations,
                                 List<ExposureAssociation> associations) {}
    private record Cursor(Instant time, UUID id) {}
    private record DistributedPolicyBaseline(String policyId, String version, String platformDefault) {}
}
