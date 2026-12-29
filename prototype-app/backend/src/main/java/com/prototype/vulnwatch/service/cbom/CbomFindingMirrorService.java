package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.service.FindingIdentity;
import com.prototype.vulnwatch.service.FindingCreationService;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.BomEvidenceState;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomFindingStatus;
import com.prototype.vulnwatch.domain.CbomRiskFinding;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingCreationSource;
import com.prototype.vulnwatch.domain.FindingDecisionState;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.CbomRiskFindingRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.CbomAssessmentRunRepository;
import com.prototype.vulnwatch.service.FindingListProjectionService;
import com.prototype.vulnwatch.service.FindingRiskService;
import com.prototype.vulnwatch.service.FindingWorkflowService;
import com.prototype.vulnwatch.service.CanonicalSuppressionMutationService;
import com.prototype.vulnwatch.service.RiskPolicyService;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Mirrors CBOM risk findings into the canonical findings list as kind {@value #KIND}, so crypto
 * findings sit beside vulnerability findings and are flagged by their type.
 *
 * <p>{@code cbom_risk_findings} stays the source of truth; each pass derives the canonical row
 * from it and is idempotent. The canonical fingerprint is {@code cbom:<cbom finding id>}.
 * An OPEN finding backed by a live document is OPEN. Acceptance is handled only by the canonical
 * suppression workflow; the mirror never creates or extends a suppression. A finding
 * the latest evaluation no longer reports, or whose document was withdrawn, is auto-closed.
 * Closing for a withdrawn document is not a remediation claim, which is why it is never
 * RESOLVED. A finding whose rule the tenant switched off, or the platform paused, is deferred with the rule's ID and is
 * restored, or closed if the risk is gone, when the rule runs again. A finding that an analyst closed in the findings list reopens only when a newer
 * ingest observes it again.
 */
@Service
public class CbomFindingMirrorService implements com.prototype.vulnwatch.service.FindingDeltaQueueService.CbomDeltaHandler {

    public static final String KIND = "CRYPTO";
    private static final Logger LOG = LoggerFactory.getLogger(CbomFindingMirrorService.class);

    private final CbomRiskFindingRepository cbomFindings;
    @org.springframework.beans.factory.annotation.Autowired
    private FindingCreationService creation;
    private final FindingRepository findings;
    private final FindingWorkflowService workflow;
    private final FindingRiskService risks;
    private final RiskPolicyService riskPolicies;
    private final FindingListProjectionService projections;
    private final ObjectMapper objectMapper;
    private final CanonicalSuppressionMutationService suppressionMutations;
    private CbomAssessmentRunRepository assessmentRuns;

    private com.prototype.vulnwatch.service.TenantService tenantService;

    @org.springframework.beans.factory.annotation.Autowired(required=false)
    public void setTenantService(com.prototype.vulnwatch.service.TenantService value){this.tenantService=value;}

    @org.springframework.beans.factory.annotation.Autowired(required=false)
    public void setAssessmentRuns(CbomAssessmentRunRepository value){this.assessmentRuns=value;}

    private CbomRulePauseService rulePauses;

    @org.springframework.beans.factory.annotation.Autowired(required=false)
    public void setRulePauses(CbomRulePauseService value){this.rulePauses=value;}

    public CbomFindingMirrorService(
            CbomRiskFindingRepository cbomFindings,
            FindingRepository findings,
            FindingWorkflowService workflow,
            FindingRiskService risks,
            RiskPolicyService riskPolicies,
            FindingListProjectionService projections,
            ObjectMapper objectMapper,
            CanonicalSuppressionMutationService suppressionMutations
    ) {
        this.cbomFindings = cbomFindings;
        this.findings = findings;
        this.workflow = workflow;
        this.risks = risks;
        this.riskPolicies = riskPolicies;
        this.projections = projections;
        this.objectMapper = objectMapper;
        this.suppressionMutations = suppressionMutations;
    }

    /** Brings every CRYPTO finding of the tenant in line with its CBOM finding. Needs tenant context. */
    @Transactional
    public int syncTenant(Tenant tenant) {
        int changed = 0;
        for (CbomRiskFinding source : cbomFindings.findByTenant_Id(tenant.getId())) {
            if (mirror(tenant, source)) {
                changed++;
            }
        }
        if (changed > 0) {
            refreshProjectionAfterCommit(tenant);
        }
        return changed;
    }

    /**
     * Mirrors only the referenced CBOM findings: the CBOM_DELTA consumer path. Ids outside the
     * tenant are ignored. Needs tenant context; joins the delta batch transaction.
     */
    @Transactional
    public int syncFindings(Tenant tenant, java.util.Collection<java.util.UUID> cbomFindingIds) {
        if (cbomFindingIds == null || cbomFindingIds.isEmpty()) {
            return 0;
        }
        int changed = 0;
        for (CbomRiskFinding source : cbomFindings.findByTenant_IdAndIdIn(tenant.getId(), cbomFindingIds)) {
            if (mirror(tenant, source)) {
                changed++;
            }
        }
        if (changed > 0) {
            refreshProjectionAfterCommit(tenant);
        }
        return changed;
    }

    @Override
    public int applyCbomDeltas(java.util.UUID tenantId, java.util.Collection<java.util.UUID> cbomFindingIds) {
        if (tenantService == null) {
            throw new IllegalStateException("Tenant resolution is unavailable for CBOM deltas");
        }
        return syncFindings(tenantService.resolveTenantUuid(tenantId), cbomFindingIds);
    }

    static String fingerprint(CbomRiskFinding source) {
        return "cbom:" + source.getId();
    }

    private boolean mirror(Tenant tenant, CbomRiskFinding source) {
        CbomComponent asset = source.getComponent();
        Instant now = Instant.now();
        if (source.getStatus() == CbomFindingStatus.OPEN
                && asset.isActive() && source.getEvidenceState() != BomEvidenceState.WITHDRAWN) {
            var result=creation.upsert(tenant,FindingIdentity.crypto(tenant.getId(),source.getId()),()->newFinding(tenant,source,now),existing ->
                openOrRefresh(tenant,source,existing,now) ? FindingCreationService.UpsertAction.UPDATED : FindingCreationService.UpsertAction.UNCHANGED);
            if(result.action()==FindingCreationService.UpsertAction.CREATED) {
                workflow.appendEvent(result.finding(),"CREATED_BY_CBOM_EVALUATION","cbom-risk-engine",
                    "Crypto finding created from a CBOM risk evaluation",Map.of("cbomFindingId",source.getId().toString()));
            }
            return result.action()!=FindingCreationService.UpsertAction.UNCHANGED;
        }
        Finding existing=creation.find(tenant,FindingIdentity.crypto(tenant.getId(),source.getId())).orElse(null);
        if (existing == null) {
            return false;
        }
        if (source.getStatus() == CbomFindingStatus.ACCEPTED) {
            // The legacy accept route is closed. Existing source rows may retain ACCEPTED for
            // history, but only the canonical workflow may change suppression state.
            return false;
        }
        boolean live = asset.isActive() && source.getEvidenceState() != BomEvidenceState.WITHDRAWN;
        if (live && source.getStatus() == CbomFindingStatus.RULE_OFF) {
            // Only an open finding is deferred; one a person deferred, accepted or closed is theirs.
            if (existing.getStatus() != FindingStatus.OPEN) {
                return false;
            }
            boolean paused = rulePauses != null && rulePauses.pausedRuleIds().contains(source.getRuleId());
            suppressionMutations.deferForPolicy(existing, source.getRuleId(),
                    paused ? "Crypto rule paused by the platform" : "Crypto rule switched off by an admin", "cbom-rules");
            findings.save(existing);
            return true;
        }
        if (existing.getStatus() != FindingStatus.OPEN && !deferredByRule(existing)) {
            return false;
        }
        boolean reported = source.getStatus() == CbomFindingStatus.RESOLVED;
        workflow.autoCloseFinding(existing,
                reported ? FindingCloseReason.AUTO_NOT_OBSERVED : FindingCloseReason.AUTO_COMPONENT_REMOVED,
                reported ? "The latest CBOM evaluation no longer reports this finding"
                        : "The CBOM document that reported this finding was withdrawn",
                Map.of("cbomFindingId", source.getId().toString()), now);
        findings.save(existing);
        return true;
    }

    private Finding newFinding(Tenant tenant,CbomRiskFinding source,Instant now) {
        Instant observedAt=source.getLastSeenAt()==null ? now : source.getLastSeenAt();
            Finding finding = new Finding();
            finding.setTenant(tenant);
            finding.setFindingKind(KIND);
            finding.setFingerprint(fingerprint(source));
            finding.setWorkflowClass("POSTURE_FINDING");
            finding.setStatus(FindingStatus.OPEN);
            finding.setDecisionState(FindingDecisionState.AFFECTED);
            finding.setCreationSource(FindingCreationSource.AUTOMATIC);
            finding.setMatchedBy("cbom-risk-engine");
            finding.setConfidenceScore(1.0);
            finding.setFirstObservedAt(observedAt);
            apply(tenant, finding, source, now);
            workflow.markObserved(finding, observedAt, null);
        return finding;
    }

    private static boolean deferredByRule(Finding finding) {
        return finding.getStatus() == FindingStatus.SUPPRESSED && finding.getSuppressedByPolicyId() != null;
    }

    private boolean openOrRefresh(Tenant tenant, CbomRiskFinding source, Finding existing, Instant now) {
        Instant observedAt = source.getLastSeenAt() == null ? now : source.getLastSeenAt();
        if (deferredByRule(existing)) {
            suppressionMutations.reopen(existing, "cbom-rules", "POLICY_TURNED_ON", "Finding reopened because its rule runs again");
            // Time while the rule was off does not count against the owner.
            if (!existing.isDueAtManual()) {
                existing.setSlaStartedAt(now);
                existing.setDueAt(null);
            }
            workflow.markObserved(existing, observedAt, null);
            apply(tenant, existing, source, now);
            existing.touch();
            return true;
        }
        String previousSeverity = existing.getSeverityOverride();
        boolean observedAgain = existing.getLastObservedAt() == null || observedAt.isAfter(existing.getLastObservedAt());
        boolean suppressionActive = existing.getStatus() == FindingStatus.SUPPRESSED
                && (existing.getSuppressedUntil() == null || existing.getSuppressedUntil().isAfter(now));
        if (suppressionActive) {
            apply(tenant, existing, source, now);
            boolean roseToCritical = !"CRITICAL".equalsIgnoreCase(previousSeverity)
                    && "CRITICAL".equalsIgnoreCase(existing.getSeverityOverride());
            if (roseToCritical) {
                suppressionMutations.reopen(existing, "cbom-delta", "SUPPRESSION_REOPENED_SEVERITY_ESCALATION",
                        "CRYPTO suppression reopened because severity rose to critical");
                workflow.markObserved(existing, observedAt, null);
                return true;
            }
            existing.touch();
            return !sameSeverity(previousSeverity, existing.getSeverityOverride());
        }
        if (existing.getStatus() == FindingStatus.OPEN) {
            if (!observedAgain && sameContent(existing, source)) {
                return false;
            }
            workflow.markObserved(existing, observedAt, null);
        } else if (observedAgain && !suppressionActive) {
            workflow.reopenByObservation(existing, observedAt, null);
            // A recurrence restarts the remediation clock.
            existing.setSlaStartedAt(observedAt);
            existing.setDueAt(null);
        } else {
            return false;
        }
        apply(tenant, existing, source, now);
        existing.touch();
        return true;
    }

    private void apply(Tenant tenant, Finding finding, CbomRiskFinding source, Instant now) {
        CbomComponent asset = source.getComponent();
        finding.setAsset(asset.getAsset());
        finding.setTitle(source.getTitle());
        finding.setPolicyId(source.getRuleId());
        finding.setPolicyVersion(source.getRuleVersion());
        finding.setReasonCode(source.getRiskClass() == null ? null : source.getRiskClass().name());
        finding.setSeverityOverride(source.getSeverity() == null ? null : source.getSeverity().name());
        finding.setEvidence(evidence(source));
        risks.apply(finding, riskPolicies.getOrCreate(tenant), now);
    }

    private boolean sameContent(Finding finding, CbomRiskFinding source) {
        return java.util.Objects.equals(finding.getTitle(), source.getTitle())
                && java.util.Objects.equals(finding.getEvidence(), evidence(source))
                && java.util.Objects.equals(finding.getSeverityOverride(),
                        source.getSeverity() == null ? null : source.getSeverity().name());
    }

    private boolean sameSeverity(String left, String right) {
        return java.util.Objects.equals(
                left == null ? null : left.toUpperCase(),
                right == null ? null : right.toUpperCase());
    }

    private String evidence(CbomRiskFinding source) {
        CbomComponent asset = source.getComponent();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("cbomFindingId", source.getId().toString());
        payload.put("cbomComponentId", asset.getId().toString());
        payload.put("assetName", asset.getName());
        var locations = CbomSourceLocations.read(asset.getSourceLocations());
        if (!locations.isEmpty()) payload.put("sourceLocations", locations);
        payload.put("assetType", asset.getAssetType() == null ? null : asset.getAssetType().name());
        if (asset.getSourceBom() != null) {
            payload.put("sourceBomId", asset.getSourceBom().getId());
            payload.put("sourceDocument", asset.getSourceBom().getDocumentName());
            payload.put("sourceDocumentChecksum", asset.getSourceBom().getChecksumSha256());
        }
        payload.put("ruleId", source.getRuleId());
        payload.put("detail", source.getDetail());
        payload.put("recommendation", source.getRecommendation());
        payload.put("impactReason", source.getDetail());
        if (assessmentRuns != null && asset.getSourceBom() != null) {
            assessmentRuns.findFirstByTenant_IdAndBom_IdAndStatusOrderByCreatedAtDesc(
                    source.getTenant().getId(), asset.getSourceBom().getId(), "SUCCEEDED").ifPresent(run -> {
                payload.put("assessmentRunId", run.getId().toString());
                payload.put("artifactChecksum", run.getArtifactChecksum());
                payload.put("rulePackage", run.getRulePackageId() + "@" + run.getRulePackageVersion());
                payload.put("rulePackageDigest", run.getRulePackageDigest());
                payload.put("evaluatorVersion", run.getEvaluatorVersion());
                payload.put("assurance", run.getConfidenceScore());
                payload.put("completeness", run.getCompletenessScore());
            });
        }
        try {
            return objectMapper.writeValueAsString(payload);
        } catch (Exception e) {
            throw new IllegalStateException("Invalid crypto finding evidence", e);
        }
    }

    private void refreshProjectionAfterCommit(Tenant tenant) {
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
                    LOG.warn("Crypto finding projection refresh failed after commit for tenant {}: {}",
                            tenant.getId(), ex.getMessage());
                }
            }
        });
    }
}
