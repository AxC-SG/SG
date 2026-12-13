package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Rescoring entry points outside the queue worker: the manual recompute trigger (queues every open finding) and the
 * intelligence publication refresh, which rescores through {@link FindingRiskService} with approved intelligence.
 */
@Service
public class FindingsScoreRecomputeService {

    private static final Logger LOG = LoggerFactory.getLogger(FindingsScoreRecomputeService.class);

    private final FindingRepository findingRepository;
    private final RiskPolicyService riskPolicyService;
    private final FindingRiskService findingRiskService;
    private final FindingRiskRescoreService rescorer;
    private final TenantSchemaExecutionService tenantSchemaExecutionService;
    private final TransactionTemplate writeTransactionTemplate;
    private TenantApprovedIntelligenceService approvedIntelligence;
    private VulnerabilitySourceFilterConfigService sourceSettings;
    private IntelligenceEvaluationFence evaluationFence;

    @org.springframework.beans.factory.annotation.Autowired
    void configurePublicationScoring(TenantApprovedIntelligenceService approvedIntelligence,
            VulnerabilitySourceFilterConfigService sourceSettings, IntelligenceEvaluationFence evaluationFence) {
        this.approvedIntelligence = approvedIntelligence;
        this.sourceSettings = sourceSettings;
        this.evaluationFence = evaluationFence;
    }

    public FindingsScoreRecomputeService(
            FindingRepository findingRepository,
            RiskPolicyService riskPolicyService,
            FindingRiskService findingRiskService,
            FindingRiskRescoreService rescorer,
            TenantSchemaExecutionService tenantSchemaExecutionService,
            PlatformTransactionManager transactionManager
    ) {
        this.findingRepository = findingRepository;
        this.riskPolicyService = riskPolicyService;
        this.findingRiskService = findingRiskService;
        this.rescorer = rescorer;
        this.tenantSchemaExecutionService = tenantSchemaExecutionService;
        this.writeTransactionTemplate = new TransactionTemplate(transactionManager);
        this.writeTransactionTemplate.setReadOnly(false);
        this.writeTransactionTemplate.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /**
     * Manual trigger: queues every open or suppressed finding of the tenant for rescoring (the queue worker applies
     * the current configuration). A configuration save queues the same work on its own.
     *
     * @return number of findings queued
     */
    public int recomputeAll(Tenant tenant) {
        int queued = tenantSchemaExecutionService.run(tenant, () -> {
            Integer count = writeTransactionTemplate.execute(status -> rescorer.enqueueAllOpen("manual-recompute"));
            return count == null ? 0 : count;
        });
        LOG.info("FindingsScoreRecompute tenant={} queued={}", tenant.getName(), queued);
        return queued;
    }

    /** Refreshes ranking metadata without applying finding observation or closure rules. */
    void refreshPublishedScores(UUID tenantId, List<UUID> findingIds) {
        try (var scope = evaluationFence.open(tenantId)) {
            List<Finding> findings = findingRepository.lockFindingsForPublishedScoring(findingIds);
            if (findings.isEmpty()) return;
            Tenant tenant = findings.get(0).getTenant();
            RiskPolicy policy = riskPolicyService.getOrCreate(tenant);
            var enabledSources = sourceSettings.enabledSourcesForCorrelation(tenant);
            Map<UUID, Vulnerability> effectiveById = new HashMap<>();
            Instant now = Instant.now();
            for (Finding finding : findings) {
                var vulnerability = finding.getVulnerability();
                var effective = effectiveById.computeIfAbsent(vulnerability.getId(),
                        ignored -> approvedIntelligence.resolve(vulnerability, enabledSources));
                FindingRiskService.Evaluation risk = findingRiskService.evaluate(finding, effective, policy, now);
                if (findingRiskService.changes(finding, risk)
                        || !Objects.equals(finding.getIntelligenceEpss(), effective.getEpssScore())) {
                    findingRiskService.write(finding, risk, now);
                    finding.setIntelligenceEpss(effective.getEpssScore());
                    evaluationFence.stamp(finding);
                    finding.touch();
                }
            }
        }
    }

}
