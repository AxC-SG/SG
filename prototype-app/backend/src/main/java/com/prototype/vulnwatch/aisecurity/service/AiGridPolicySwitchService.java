package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.CanonicalSuppressionMutationService;
import com.prototype.vulnwatch.service.FindingRiskService;
import com.prototype.vulnwatch.service.FindingWorkflowService;
import com.prototype.vulnwatch.service.RiskPolicyService;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Turns AI policies on and off for a tenant and keeps a tenant in step with the platform catalog.
 *
 * <p>A policy that stops running defers its open findings; it never closes them, because nothing was fixed. When it runs
 * again, exactly those findings reopen and the policy checks the latest scan. Findings a person deferred, accepted or
 * closed are never touched. Only a retired policy closes its findings.
 */
@Service
public class AiGridPolicySwitchService {
    private static final String ROLLOUT_ACTOR = "ai-policy-rollout";

    private final NamedParameterJdbcTemplate jdbc;
    private final TenantSchemaExecutionService tenantExecution;
    private final TransactionTemplate transactions;
    private final AiGridAssessmentService assessments;
    private final AiGridAssessmentWorker worker;
    private final AiGridFindingService projections;
    private final FindingRepository findings;
    private final CanonicalSuppressionMutationService suppressions;
    private final FindingWorkflowService workflow;
    private final FindingRiskService risks;
    private final RiskPolicyService riskPolicies;
    private final AuditEventService audit;

    public AiGridPolicySwitchService(NamedParameterJdbcTemplate jdbc, TenantSchemaExecutionService tenantExecution,
                                     PlatformTransactionManager transactionManager, AiGridAssessmentService assessments,
                                     AiGridAssessmentWorker worker, AiGridFindingService projections,
                                     FindingRepository findings, CanonicalSuppressionMutationService suppressions,
                                     FindingWorkflowService workflow, FindingRiskService risks,
                                     RiskPolicyService riskPolicies, AuditEventService audit) {
        this.jdbc = jdbc;
        this.tenantExecution = tenantExecution;
        this.transactions = new TransactionTemplate(transactionManager);
        this.assessments = assessments;
        this.worker = worker;
        this.projections = projections;
        this.findings = findings;
        this.suppressions = suppressions;
        this.workflow = workflow;
        this.risks = risks;
        this.riskPolicies = riskPolicies;
        this.audit = audit;
    }

    public SwitchResult setEnabled(Tenant tenant, String policyId, boolean enabled, String reason, String actor) {
        if (AiRuntimeScope.runtimePolicy(policyId, null)) AiRuntimeScope.requireInScope();
        return tenantExecution.run(tenant, () -> transactions.execute(status -> {
            assessments.lockTenant(tenant);
            PolicyState policy = states(policyId).stream().filter(PolicyState::live).findFirst().orElseThrow(
                    () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "AI policy not found"));
            if (policy.off() != enabled) return new SwitchResult(policyId, enabled, 0);
            int affected = apply(tenant, policy, enabled, reason, actor);
            if (enabled) assessLatest(tenant, Set.of(policyId));
            return new SwitchResult(policyId, enabled, affected);
        }));
    }

    /** Turns on every policy this tenant turned off. */
    public EnableAllResult enableAll(Tenant tenant, String reason, String actor) {
        return tenantExecution.run(tenant, () -> transactions.execute(status -> {
            assessments.lockTenant(tenant);
            List<PolicyState> live = states("").stream().filter(PolicyState::live).toList();
            Set<String> changed = new LinkedHashSet<>();
            for (PolicyState policy : live) if (policy.off()) {
                apply(tenant, policy, true, reason, actor);
                changed.add(policy.policyId());
            }
            if (!changed.isEmpty()) assessLatest(tenant, changed);
            return new EnableAllResult(live.size(), changed.size());
        }));
    }

    private int apply(Tenant tenant, PolicyState policy, boolean enabled, String reason, String actor) {
        String selection = enabled ? "ENABLED" : "DISABLED";
        MapSqlParameterSource row = new MapSqlParameterSource().addValue("policyId", policy.policyId())
                .addValue("tenantId", tenant.getId()).addValue("selection", selection).addValue("actor", actor)
                .addValue("reason", reason).addValue("version", policy.liveVersion())
                .addValue("previous", policy.off() ? "DISABLED" : "ENABLED").addValue("id", UUID.randomUUID());
        jdbc.update("""
                insert into ai_grid_policy_selections
                    (policy_id,tenant_id,selection,updated_by,reason,platform_policy_version,tenant_configured_at)
                values (:policyId,:tenantId,:selection,:actor,:reason,:version,now())
                on conflict (policy_id) do update set selection=excluded.selection,updated_by=excluded.updated_by,
                    reason=excluded.reason,platform_policy_version=excluded.platform_policy_version,
                    updated_at=now(),tenant_configured_at=now()
                """, row);
        jdbc.update("""
                insert into ai_grid_policy_selection_history (id,tenant_id,policy_id,previous_selection,selection,actor,reason)
                values (:id,:tenantId,:policyId,:previous,:selection,:actor,:reason)
                """, row);
        // The coverage and readiness pages read these rows until the next assessment rebuilds them.
        jdbc.update("update ai_grid_current_expected_candidates set selection=:selection where policy_id=:policyId", row);
        jdbc.update("""
                update ai_grid_policy_readiness set selection=:selection where policy_id=:policyId
                   and coverage_epoch_id=(select epoch_id from ai_grid_current_coverage_state)
                """, row);
        int affected = enabled ? restore(tenant, policy.policyId(), actor)
                : defer(tenant, policy, "Policy turned off by an admin", actor);
        audit.record(enabled ? "ai_grid.policy.turned_on" : "ai_grid.policy.turned_off", "ai_grid_policy",
                policy.policyId(), "{\"" + (enabled ? "restoredFindings" : "deferredFindings") + "\":" + affected + "}");
        return affected;
    }

    /**
     * Brings one tenant in step with the catalog: a new or changed live version is checked against the latest scan, a
     * paused policy's findings are deferred, a retired policy's findings are closed. Repeating it changes nothing.
     */
    public int reconcile(Tenant tenant) {
        return tenantExecution.run(tenant, () -> {
            // Most runs find nothing to do, so look before taking the tenant lock.
            if (states("").stream().noneMatch(PolicyState::needsWork)) return 0;
            return transactions.execute(status -> {
                assessments.lockTenant(tenant);
                Set<String> assess = new LinkedHashSet<>();
                int changed = 0;
                for (PolicyState policy : states("")) {
                    if (!policy.needsWork()) continue;
                    changed++;
                    if (!policy.live()) jdbc.update("delete from ai_grid_current_expected_candidates where policy_id=:policyId",
                            Map.of("policyId", policy.policyId()));
                    if (policy.retired()) {
                        close(tenant, policy);
                    } else if (!policy.live()) {
                        defer(tenant, policy, "Policy paused by the platform", ROLLOUT_ACTOR);
                    } else if (policy.off()) {
                        defer(tenant, policy, "Policy turned off by an admin", ROLLOUT_ACTOR);
                    } else {
                        restore(tenant, policy.policyId(), ROLLOUT_ACTOR);
                        assess.add(policy.policyId());
                    }
                    recordApplied(tenant, policy);
                }
                if (!assess.isEmpty()) assessLatest(tenant, assess);
                return changed;
            });
        });
    }

    private void recordApplied(Tenant tenant, PolicyState policy) {
        jdbc.update("""
                insert into ai_grid_policy_selections
                    (policy_id,tenant_id,selection,updated_by,reason,platform_policy_version)
                values (:policyId,:tenantId,'ENABLED',:actor,'On by default',:version)
                on conflict (policy_id) do update set platform_policy_version=excluded.platform_policy_version
                """, new MapSqlParameterSource().addValue("policyId", policy.policyId()).addValue("tenantId", tenant.getId())
                .addValue("actor", ROLLOUT_ACTOR).addValue("version", policy.liveVersion()));
    }

    private int defer(Tenant tenant, PolicyState policy, String reason, String actor) {
        List<Finding> open = findings.findAiFindingsOfPolicies(tenant, policy.findingKeys(), List.of(FindingStatus.OPEN));
        for (Finding finding : open) suppressions.deferForPolicy(finding, policy.policyId(), reason, actor);
        return saved(tenant, open);
    }

    private int restore(Tenant tenant, String policyId, String actor) {
        List<Finding> deferred = findings.findByTenantAndSuppressedByPolicyIdOrderById(tenant, policyId);
        if (deferred.isEmpty()) return 0;
        Instant now = Instant.now();
        Set<UUID> gone = subjectsGone(deferred);
        var riskPolicy = riskPolicies.getOrCreate(tenant);
        for (Finding finding : deferred) {
            if (gone.contains(finding.getId())) {
                workflow.autoCloseFinding(finding, FindingCloseReason.AUTO_NOT_OBSERVED,
                        "Resource was removed while the policy was off", Map.of("policyId", policyId), now);
                continue;
            }
            suppressions.reopen(finding, actor, "POLICY_TURNED_ON", "Finding reopened because its policy runs again");
            // Time while the policy was off does not count against the owner.
            if (!finding.isDueAtManual()) {
                finding.setSlaStartedAt(now);
                finding.setDueAt(null);
            }
            risks.apply(finding, riskPolicy, now);
        }
        return saved(tenant, deferred) - gone.size();
    }

    private Set<UUID> subjectsGone(List<Finding> deferred) {
        return new HashSet<>(jdbc.queryForList("""
                select s.finding_id from finding_subjects s join ai_security_artifacts a on a.id=s.subject_id
                 where s.finding_id in (:ids) and s.subject_type='ARTIFACT' and s.subject_role='PRIMARY' and not a.active
                """, Map.of("ids", deferred.stream().map(Finding::getId).toList()), UUID.class));
    }

    private void close(Tenant tenant, PolicyState policy) {
        List<Finding> remaining = findings.findAiFindingsOfPolicies(tenant, policy.findingKeys(),
                List.of(FindingStatus.OPEN, FindingStatus.SUPPRESSED));
        Instant now = Instant.now();
        for (Finding finding : remaining) workflow.autoCloseFinding(finding,
                FindingCloseReason.AUTO_POLICY_PLATFORM_DEPRECATED, "AI finding closed because its policy was retired",
                Map.of("policyId", policy.policyId()), now);
        saved(tenant, remaining);
    }

    private int saved(Tenant tenant, List<Finding> changed) {
        if (!changed.isEmpty()) {
            findings.saveAll(changed);
            projections.refreshProjectionAfterCommit(tenant);
        }
        return changed.size();
    }

    /** A tenant without a complete scan has nothing to check yet; its first scan runs every live policy. */
    private void assessLatest(Tenant tenant, Set<String> policyIds) {
        UUID run = jdbc.query("""
                select run_id from ai_security_snapshot_scopes where status='COMPLETE'
                 order by completed_at desc nulls last,run_id desc limit 1
                """, rs -> rs.next() ? rs.getObject(1, UUID.class) : null);
        if (run != null) worker.enqueue(tenant, run, policyIds);
    }

    private List<PolicyState> states(String policyId) {
        return jdbc.query("""
                select d.policy_id,d.paused,live.version live_version,newest.catalog_status='RETIRED' retired,
                       coalesce(s.selection,'ENABLED')='DISABLED' off,s.platform_policy_version applied,
                       newest.correlation_id,
                       exists (select 1 from findings f where f.policy_id in (d.policy_id,newest.correlation_id)
                                and f.finding_kind in ('AI_POSTURE','AI_EXPOSURE') and f.status='OPEN') open_findings,
                       exists (select 1 from findings f where f.policy_id in (d.policy_id,newest.correlation_id)
                                and f.finding_kind in ('AI_POSTURE','AI_EXPOSURE') and f.status='SUPPRESSED') deferred_findings
                  from platform.ai_grid_policy_distribution d
                  join lateral (select v.catalog_status,
                                       v.evaluation_definition_json#>>'{correlationPath,correlationId}' correlation_id
                                  from platform.ai_grid_policy_versions v where v.policy_id=d.policy_id
                                   and v.evaluation_mode not like 'RUNTIME\\_%'
                                 order by string_to_array(v.version,'.')::int[] desc limit 1) newest on true
                  left join platform.ai_grid_policy_versions live on live.policy_id=d.policy_id
                       and live.lifecycle='PUBLISHED'
                  left join ai_grid_policy_selections s on s.policy_id=d.policy_id
                 where (:policyId='' or d.policy_id=:policyId) and d.policy_id not like 'AGCF-RT-%'
                 order by d.policy_id
                """, Map.of("policyId", policyId), (rs, row) -> {
            boolean paused = rs.getBoolean("paused");
            return new PolicyState(rs.getString("policy_id"), paused ? null : rs.getString("live_version"),
                    rs.getBoolean("retired"), rs.getBoolean("off"), rs.getString("applied"),
                    rs.getString("correlation_id"), rs.getBoolean("open_findings"), rs.getBoolean("deferred_findings"));
        });
    }

    /** The live version is null while the policy is paused, retired or still a draft here. */
    private record PolicyState(String policyId, String liveVersion, boolean retired, boolean off, String applied,
                               String correlationId, boolean openFindings, boolean deferredFindings) {
        boolean live() { return liveVersion != null; }

        boolean needsWork() {
            if (retired) return openFindings || deferredFindings || applied != null;
            if (live() && !off) return !liveVersion.equals(applied);
            return openFindings || !java.util.Objects.equals(liveVersion, applied);
        }

        /** Attack-path findings carry the correlation ID instead of the policy ID. */
        List<String> findingKeys() {
            List<String> keys = new ArrayList<>(List.of(policyId));
            if (correlationId != null) keys.add(correlationId);
            return keys;
        }
    }

    public record SwitchResult(String policyId, boolean enabled, int affectedFindings) {}
    public record EnableAllResult(int livePolicies, int turnedOn) {}
}
