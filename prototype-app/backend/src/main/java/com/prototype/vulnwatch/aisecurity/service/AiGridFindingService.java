package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.service.FindingIdentity;
import com.prototype.vulnwatch.service.FindingCreationService;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingCreationSource;
import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingDecisionState;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.service.FindingListProjectionService;
import com.prototype.vulnwatch.service.FindingRiskService;
import com.prototype.vulnwatch.service.FindingWorkflowService;
import com.prototype.vulnwatch.service.RiskPolicyService;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/** Graduates governed AI assessments into the canonical finding lifecycle. */
@Service
@org.springframework.transaction.annotation.Transactional
public class AiGridFindingService {
    private static final Logger LOG = LoggerFactory.getLogger(AiGridFindingService.class);
    @org.springframework.beans.factory.annotation.Autowired
    private FindingCreationService creation;
    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper objectMapper;
    private final FindingRepository findings;
    private final RiskPolicyService riskPolicies;
    private final FindingRiskService risks;
    private final FindingWorkflowService workflow;
    private final FindingListProjectionService projections;

    public AiGridFindingService(NamedParameterJdbcTemplate jdbc, ObjectMapper objectMapper,
                                FindingRepository findings, RiskPolicyService riskPolicies,
                                FindingRiskService risks, FindingWorkflowService workflow,
                                FindingListProjectionService projections) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
        this.findings = findings;
        this.riskPolicies = riskPolicies;
        this.risks = risks;
        this.workflow = workflow;
        this.projections = projections;
    }


    @Transactional
    public boolean reconcile(Tenant tenant, AssessmentResult assessment) {
        if ("EXECUTION".equals(assessment.subjectType())
                || AiRuntimeScope.runtimePolicy(assessment.policyId(), null)) return false;
        if (AiGridHealthCheckService.RULES.contains(assessment.policyId())) return false;
        boolean workflowEnabled = "REQUIRED".equals(assessment.selection())
                || "ENABLED".equals(assessment.selection());
        if (!workflowEnabled) return closeForPolicyDowngrade(tenant, assessment);
        if ("FAIL".equals(assessment.decision())) return openOrUpdate(tenant, assessment);
        if ("PASS".equals(assessment.decision())) return closeVerified(tenant, assessment);
        return false;
    }

    /** Withdraws a baseline-relative claim without asserting remediation or a passing control. */
    public boolean withdrawBaselineComparison(Tenant tenant, AssessmentResult assessment) {
        Finding finding = creation.find(tenant,identity(tenant,assessment)).orElse(null);
        if (finding == null || finding.getStatus() == FindingStatus.AUTO_CLOSED) return false;
        Map<String, Object> evidence = new java.util.LinkedHashMap<>();
        evidence.put("policyId", assessment.policyId());
        evidence.put("comparisonOutcome", assessment.reasonCode());
        evidence.put("assessmentId", assessment.assessmentId());
        if (assessment.runId() != null) evidence.put("runId", assessment.runId());
        workflow.autoCloseFinding(finding, FindingCloseReason.AUTO_NOT_OBSERVED,
                "Baseline comparison is unavailable; the previous change claim cannot be assessed", evidence, Instant.now());
        finding.setAssessmentId(assessment.assessmentId());
        finding.setReasonCode(assessment.reasonCode());
        findings.save(finding);
        return true;
    }

    /**
     * Closes owner-facing AI findings when a policy is no longer available or enabled.
     * This keeps policy administration on the canonical finding workflow.
     */
    @Transactional
    public int closeForPolicy(Tenant tenant, String policyId) {
        return closeForPolicy(tenant, policyId, FindingCloseReason.AUTO_POLICY_NOT_OWNER_FACING);
    }

    @Transactional
    public int closeForPolicy(Tenant tenant, String policyId, FindingCloseReason reason) {
        List<Finding> candidates = findings.findOpenAiFindingsByTenantAndPolicy(tenant, policyId);
        Instant closedAt = Instant.now();
        for (Finding finding : candidates) {
            workflow.autoCloseFinding(
                    finding,
                    reason,
                    "AI finding auto-closed because the policy is inactive",
                    Map.of("policyId", policyId),
                    closedAt);
        }
        if (!candidates.isEmpty()) {
            findings.saveAll(candidates);
            refreshProjectionAfterCommit(tenant);
        }
        return candidates.size();
    }

    /** Closes a finding that another rule now reports, without claiming that anything was fixed. */
    public boolean closeCovered(Tenant tenant, AssessmentResult assessment, String coveringPolicyId) {
        Finding finding = creation.find(tenant,identity(tenant,assessment)).orElse(null);
        if (finding == null || (finding.getStatus() != FindingStatus.OPEN
                && finding.getStatus() != FindingStatus.SUPPRESSED)) return false;
        workflow.autoCloseFinding(finding, FindingCloseReason.AUTO_DUPLICATE,
                "AI finding auto-closed because " + coveringPolicyId + " now reports this problem",
                Map.of("policyId", assessment.policyId(), "reportedBy", coveringPolicyId,
                        "assessmentId", assessment.assessmentId(), "runId", assessment.runId()), Instant.now());
        finding.setAssessmentId(assessment.assessmentId());
        finding.setPolicyVersion(assessment.policyVersion());
        finding.setReasonCode(assessment.reasonCode());
        findings.save(finding);
        return true;
    }

    /** Closes a finding whose resource the rule no longer covers, without claiming that anything was fixed. */
    public boolean closeOutsideScope(Tenant tenant, AssessmentResult assessment) {
        Finding finding = creation.find(tenant,identity(tenant,assessment)).orElse(null);
        if (finding == null || (finding.getStatus() != FindingStatus.OPEN
                && finding.getStatus() != FindingStatus.SUPPRESSED)) return false;
        workflow.autoCloseFinding(finding, FindingCloseReason.AUTO_NOT_OBSERVED,
                "AI finding auto-closed because the rule no longer applies to this resource",
                Map.of("policyId", assessment.policyId(), "assessmentId", assessment.assessmentId(),
                        "runId", assessment.runId()), Instant.now());
        finding.setAssessmentId(assessment.assessmentId());
        finding.setPolicyVersion(assessment.policyVersion());
        finding.setReasonCode(assessment.reasonCode());
        findings.save(finding);
        return true;
    }

    /** Moves open health findings to the health view. Findings that are already closed keep their history. */
    public int closeForHealthView(Tenant tenant, String policyId) {
        if (!AiGridHealthCheckService.RULES.contains(policyId)) return 0;
        List<Finding> open = findings.findOpenAiFindingsByTenantAndPolicy(tenant, policyId);
        for (Finding finding : open) workflow.autoCloseFinding(finding, FindingCloseReason.AUTO_POLICY_NOT_OWNER_FACING,
                "AI finding auto-closed because this check is now shown as resource health",
                Map.of("policyId", policyId), Instant.now());
        if (!open.isEmpty()) {
            findings.saveAll(open);
            refreshProjectionAfterCommit(tenant);
        }
        return open.size();
    }

    /** Closes findings on a kind of resource that the rule's current version no longer checks. History is kept. */
    public int closeForMovedSubjects(Tenant tenant, String policyId) {
        java.util.Set<java.util.UUID> moved = new java.util.HashSet<>(jdbc.queryForList("""
                select s.finding_id from finding_subjects s
                  join findings f on f.id=s.finding_id and f.policy_id=:policyId and f.status in ('OPEN','SUPPRESSED')
                   and f.finding_kind='AI_POSTURE'
                  join ai_security_artifacts a on a.id=s.subject_id
                  join %s p on p.policy_id=f.policy_id and p.version<>f.policy_version
                 where s.subject_type='ARTIFACT' and s.subject_role='PRIMARY'
                   and jsonb_array_length(p.native_kinds_json)>0
                   and not jsonb_exists(p.native_kinds_json,a.native_kind)
                """.formatted(AiGridPolicyResolution.versions(":tenantId")),
                Map.of("policyId", policyId, "tenantId", tenant.getId()), java.util.UUID.class));
        if (moved.isEmpty()) return 0;
        List<Finding> closing = findings.findOpenAiFindingsByTenantAndPolicy(tenant, policyId).stream()
                .filter(finding -> moved.contains(finding.getId())).toList();
        Instant closedAt = Instant.now();
        for (Finding finding : closing) workflow.autoCloseFinding(finding, FindingCloseReason.AUTO_POLICY_VERSION_SUPERSEDED,
                "AI finding auto-closed because the rule now checks a different kind of resource",
                Map.of("policyId", policyId), closedAt);
        findings.saveAll(closing);
        refreshProjectionAfterCommit(tenant);
        return closing.size();
    }

    private FindingIdentity identity(Tenant tenant,AssessmentResult assessment) {
        return FindingIdentity.posture(tenant.getId(),assessment.policyId(),assessment.subjectType(),assessment.subjectId());
    }

    private boolean openOrUpdate(Tenant tenant, AssessmentResult assessment) {
        Instant observedAt = Instant.now();
        String evidence = json(Map.of("assessmentId", assessment.assessmentId(),
                "runId", assessment.runId(), "policyId", assessment.policyId(),
                "policyVersion", assessment.policyVersion(), "facts", assessment.inputFacts()));
        var result=creation.upsert(tenant,identity(tenant,assessment),()->{
            Finding finding = new Finding();
            finding.setTenant(tenant);
            finding.setFindingKind("AI_POSTURE");
            finding.setFingerprint(identity(tenant,assessment).fingerprint());
            finding.setWorkflowClass("POSTURE_FINDING");
            finding.setStatus(FindingStatus.OPEN);
            finding.setDecisionState(FindingDecisionState.AFFECTED);
            finding.setCreationSource(FindingCreationSource.AI_SECURITY);
            finding.setMatchedBy("ai-grid-policy");
            finding.setConfidenceScore(1.0);
            finding.setFirstObservedAt(observedAt);
            finding.setSeverityOverride(assessment.severity());
            applyAssessment(finding, assessment, evidence);
            workflow.markObserved(finding, observedAt, assessment.runId());
            return finding;
        },finding -> {
            FindingStatus previous=finding.getStatus();
            boolean suppressionActive = finding.getStatus() == FindingStatus.SUPPRESSED
                    && (finding.getSuppressedUntil() == null || finding.getSuppressedUntil().isAfter(observedAt));
            if (!suppressionActive && finding.getStatus() != FindingStatus.OPEN) {
                workflow.reopenByObservation(finding, observedAt, assessment.runId());
                // A recurrence restarts the remediation clock.
                finding.setSlaStartedAt(observedAt);
                finding.setDueAt(null);
            } else {
                workflow.markObserved(finding, observedAt, assessment.runId());
            }
            applyAssessment(finding, assessment, evidence);
            finding.touch();
            return previous!=finding.getStatus()?FindingCreationService.UpsertAction.REOPENED:FindingCreationService.UpsertAction.UPDATED;
        });
        Finding finding=result.finding();
        if(result.action()==FindingCreationService.UpsertAction.CREATED) {
            workflow.appendEvent(finding, "CREATED_BY_AI_ASSESSMENT", "ai-grid-policy",
                    "AI posture finding created from a complete governed assessment",
                    Map.of("assessmentId", assessment.assessmentId(), "runId", assessment.runId()));
        }
        linkSubject(tenant, finding.getId(), assessment.subjectType(), assessment.subjectId());
        // Scored after the subject link so the AI context of the subject counts.
        if (risks.apply(finding, riskPolicies.getOrCreate(tenant), observedAt)) findings.save(finding);
        return true;
    }

    private boolean closeVerified(Tenant tenant, AssessmentResult assessment) {
        Finding finding = creation.find(tenant,identity(tenant,assessment)).orElse(null);
        if (finding == null || finding.getStatus() == FindingStatus.RESOLVED) return false;
        Instant observedAt = Instant.now();
        finding.setEvidence(json(Map.of("assessmentId", assessment.assessmentId(),
                "runId", assessment.runId(), "policyId", assessment.policyId(),
                "policyVersion", assessment.policyVersion(), "facts", assessment.inputFacts(),
                "closure", "VERIFIED_REMEDIATION")));
        finding.setPolicyVersion(assessment.policyVersion());
        finding.setReasonCode(assessment.reasonCode());
        workflow.resolveByVerifiedReassessment(finding, assessment.assessmentId(), observedAt, assessment.runId());
        findings.save(finding);
        return true;
    }

    private boolean closeForPolicyDowngrade(Tenant tenant, AssessmentResult assessment) {
        Finding finding = creation.find(tenant,identity(tenant,assessment)).orElse(null);
        if (finding == null || (finding.getStatus() == FindingStatus.AUTO_CLOSED
                && finding.getClosedReason() == FindingCloseReason.AUTO_POLICY_NOT_OWNER_FACING)) {
            return false;
        }
        workflow.autoCloseFinding(finding, FindingCloseReason.AUTO_POLICY_NOT_OWNER_FACING,
                "AI finding auto-closed because its policy is no longer owner-facing",
                Map.of("policyId", assessment.policyId(), "selection", assessment.selection(),
                        "assessmentId", assessment.assessmentId(), "runId", assessment.runId()), Instant.now());
        finding.setAssessmentId(assessment.assessmentId());
        finding.setPolicyVersion(assessment.policyVersion());
        finding.setReasonCode("POLICY_" + assessment.selection());
        findings.save(finding);
        return true;
    }

    public void refreshProjectionAfterCommit(Tenant tenant) {
        if (!TransactionSynchronizationManager.isActualTransactionActive()) {
            projections.refreshTenant(tenant);
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                try {
                    projections.refreshTenant(tenant);
                } catch (RuntimeException ex) {
                    LOG.warn("AI Grid finding projection refresh failed after commit for tenant {}: {}",
                            tenant.getId(), ex.getMessage());
                }
            }
        });
    }

    private void applyAssessment(Finding finding, AssessmentResult assessment, String evidence) {
        finding.setTitle(assessment.title());
        finding.setPolicyId(assessment.policyId());
        finding.setPolicyVersion(assessment.policyVersion());
        finding.setReasonCode(assessment.reasonCode());
        finding.setAssessmentId(assessment.assessmentId());
        finding.setSeverityOverride(assessment.severity());
        finding.setEvidence(evidence);
    }

    private void linkSubject(Tenant tenant, UUID findingId, String subjectType, UUID subjectId) {
        jdbc.update("""
                insert into finding_subjects (id, tenant_id, finding_id, subject_type, subject_id, subject_role)
                values (:id, :tenantId, :findingId, :subjectType, :subjectId, 'PRIMARY')
                on conflict do nothing
                """, new MapSqlParameterSource().addValue("id", UUID.randomUUID()).addValue("tenantId", tenant.getId())
                .addValue("findingId", findingId).addValue("subjectType", subjectType).addValue("subjectId", subjectId));
    }

    private String json(Object value) {
        try { return objectMapper.writeValueAsString(value); }
        catch (Exception e) { throw new IllegalArgumentException("Invalid finding evidence", e); }
    }

    public record AssessmentResult(UUID assessmentId, UUID runId, String policyId, String policyVersion,
                                   String title, String severity, String selection, String decision,
                                   String reasonCode, UUID subjectId, String fingerprint,
                                   Map<String, Object> inputFacts, String subjectType) {
        public AssessmentResult(UUID assessmentId, UUID runId, String policyId, String policyVersion,
                                String title, String severity, String selection, String decision,
                                String reasonCode, UUID subjectId, String fingerprint,
                                Map<String, Object> inputFacts) {
            this(assessmentId, runId, policyId, policyVersion, title, severity, selection, decision,
                    reasonCode, subjectId, fingerprint, inputFacts, "ARTIFACT");
        }
        @com.fasterxml.jackson.annotation.JsonProperty("assessmentState")
        public String assessmentState() {
            return deriveAssessmentState(decision, reasonCode);
        }

        public static String deriveAssessmentState(String decision, String reasonCode) {
            if ("PASS".equals(decision) || "FAIL".equals(decision)) return decision;
            if ("ERROR".equals(decision)) return "UNKNOWN";
            if ("NO_DECISION".equals(decision)) {
                return switch (reasonCode == null ? "" : reasonCode) {
                    case "OUT_OF_SCOPE", "CAPABILITY_UNAVAILABLE", "DECISION_SCOPE_UNSUPPORTED",
                            "POLICY_PAUSED_PENDING_EVIDENCE" -> "NOT_ASSESSED";
                    default -> "UNKNOWN";
                };
            }
            if ("NOT_APPLICABLE".equals(decision)) return "NOT_ASSESSED";
            return "UNKNOWN";
        }
    }
}
