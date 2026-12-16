package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.service.FindingRiskContext;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Vulnerability;
import java.time.Instant;
import java.util.Objects;
import org.springframework.stereotype.Service;

/**
 * The single write path for a finding's Risk: {@code risk_score}, {@code risk_reasons}, {@code risk_config_version},
 * {@code risk_scored_at}, {@code risk_context_valid_until} and the deadline that follows from Risk. Every finding kind
 * is scored by the tenant's Findings Score configuration over {@link FindingRiskContext} attributes.
 *
 * <p>Deadline rule (AI vulnerability scope plan, Phase 3 §7): the deadline is the clock start
 * ({@code sla_started_at}, else first observed) plus the band days for the current Risk and asset criticality. It is
 * kept unchanged when a person set it, while an exposure's clock is paused (NEEDS_EVIDENCE), and once it has passed:
 * a lower band never un-breaches a finding. A path that restarts the clock (a recurrence) clears {@code due_at} first.
 *
 * <p>Callers own the transaction, the tenant context and the save.
 */
@Service
public class FindingRiskService {

    @org.springframework.beans.factory.annotation.Autowired
    private com.prototype.vulnwatch.repo.FindingExposureRepository exposures;
    private final FindingsScoreService scores;
    private final FindingRiskContext context;
    private final FindingSlaService sla;
    private final ObjectMapper objectMapper;

    public FindingRiskService(FindingsScoreService scores, FindingRiskContext context, FindingSlaService sla,
                              ObjectMapper objectMapper) {
        this.scores = scores;
        this.context = context;
        this.sla = sla;
        this.objectMapper = objectMapper;
    }

    /** What a rescore would write. */
    public record Evaluation(FindingRisk risk, String reasonsJson, int configVersion, Instant contextValidUntil,
                             Instant dueAt) {
        public double score() {
            return risk.score();
        }
    }

    public Evaluation evaluate(Finding finding, RiskPolicy policy, Instant now) {
        return evaluate(finding, finding.getVulnerability(), policy, now);
    }

    /** Evaluates with {@code vulnerability} in place of the finding's own (approved effective intelligence). */
    public Evaluation evaluate(Finding finding, Vulnerability vulnerability, RiskPolicy policy, Instant now) {
        if (finding.getPackageIdentityKey()!=null && exposures!=null) {
            Evaluation strongest = null;
            for (var exposure : exposures.findByTenantIdAndFinding_Id(finding.getTenant().getId(),finding.getId())) {
                if (!"AFFECTED".equals(exposure.getState())) continue;
                Finding scoped = new Finding();
                org.springframework.beans.BeanUtils.copyProperties(finding,scoped);
                scoped.setPackageIdentityKey(null);scoped.setComponent(exposure.getComponent());scoped.setVulnerability(exposure.getVulnerability());
                scoped.setIntelligenceSeverity(exposure.getSeverity());scoped.setIntelligenceInKev(exposure.getVulnerability().isInKev());scoped.setIntelligenceEpss(exposure.getVulnerability().getEpssScore());
                Evaluation evaluated = evaluate(scoped,exposure.getVulnerability(),policy,now);
                if (strongest==null || evaluated.score()>strongest.score()) strongest=evaluated;
            }
            if (strongest!=null) return strongest;
        }
        FindingRiskContext.Resolved resolved = context.resolve(finding, vulnerability, now);
        FindingRisk risk = scores.score(policy.getFindingsScoreConfig(), resolved.attributes());
        return new Evaluation(risk, json(risk), policy.getFindingsScoreVersion(), resolved.contextValidUntil(),
                deadline(finding, risk.score(), policy, now));
    }

    /** True when writing {@code evaluation} would change the finding. */
    public boolean changes(Finding finding, Evaluation evaluation) {
        return Double.compare(finding.getRiskScore(), evaluation.score()) != 0
                || !Objects.equals(finding.getDueAt(), evaluation.dueAt())
                || !Objects.equals(finding.getRiskContextValidUntil(), evaluation.contextValidUntil())
                || !Objects.equals(finding.getRiskConfigVersion(), evaluation.configVersion())
                || !sameJson(finding.getRiskReasons(), evaluation.reasonsJson());
    }

    /** Writes the evaluation; returns whether anything changed. The scoring time moves only on a change. */
    public boolean write(Finding finding, Evaluation evaluation, Instant now) {
        boolean changed = changes(finding, evaluation);
        if (!changed && finding.getRiskScoredAt() != null) {
            return false;
        }
        finding.setRiskScore(evaluation.score());
        finding.setRiskReasons(evaluation.reasonsJson());
        finding.setRiskConfigVersion(evaluation.configVersion());
        finding.setRiskContextValidUntil(evaluation.contextValidUntil());
        finding.setDueAt(evaluation.dueAt());
        finding.setRiskScoredAt(now);
        return changed;
    }

    /** Evaluates and writes. */
    public boolean apply(Finding finding, RiskPolicy policy, Instant now) {
        return write(finding, evaluate(finding, policy, now), now);
    }

    Instant deadline(Finding finding, double score, RiskPolicy policy, Instant now) {
        Instant current = finding.getDueAt();
        if (finding.isDueAtManual() || "NEEDS_EVIDENCE".equals(finding.getWorkflowClass())) {
            return current;
        }
        if (current != null && current.isBefore(now)) {
            return current;
        }
        Instant start = finding.getSlaStartedAt() != null ? finding.getSlaStartedAt() : finding.getFirstObservedAt();
        return sla.deriveDueAt(start, score, finding.getAsset(), policy);
    }

    private String json(FindingRisk risk) {
        try {
            return objectMapper.writeValueAsString(risk.reasons());
        } catch (Exception e) {
            throw new IllegalStateException("Risk reasons could not be serialized", e);
        }
    }

    /** Compares as JSON: PostgreSQL returns jsonb with its own spacing and key order. */
    private boolean sameJson(String stored, String next) {
        if (Objects.equals(stored, next)) return true;
        try {
            JsonNode left = stored == null ? null : objectMapper.readTree(stored);
            JsonNode right = next == null ? null : objectMapper.readTree(next);
            return Objects.equals(left, right);
        } catch (Exception e) {
            return false;
        }
    }
}
