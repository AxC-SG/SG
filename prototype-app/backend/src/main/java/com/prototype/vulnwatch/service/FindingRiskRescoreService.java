package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.RiskPolicyRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Keeps Risk current without user action (AI vulnerability scope plan, Phase 3 §8). Work arrives as
 * {@code RISK_RESCORE} entries on {@code finding_delta_queue}:
 * <ul>
 *   <li>database triggers (tenant V100) queue the findings affected by asset, owner, AI-BOM link, AI Grid evidence,
 *   exposure path and system changes;</li>
 *   <li>a Findings Score configuration save queues every open finding ({@link #enqueueAllOpen});</li>
 *   <li>the hourly sweep queues findings whose AI evidence stopped counting ({@code risk_context_valid_until}), that were
 *   scored with an older configuration version, or were never scored.</li>
 * </ul>
 * The queue worker calls {@link #rescore}, which writes through {@link FindingRiskService} only when Risk, its reasons
 * or the deadline change. CVE findings are scored with the tenant's approved effective intelligence, as on creation.
 */
@Service
public class FindingRiskRescoreService implements FindingDeltaQueueService.RiskRescoreHandler {

    private static final Logger LOG = LoggerFactory.getLogger(FindingRiskRescoreService.class);
    /** Most findings one sweep queues per tenant; the next hour picks up the rest. */
    static final int SWEEP_LIMIT = 5_000;
    private static final Set<FindingStatus> RESCORED = Set.of(FindingStatus.OPEN, FindingStatus.SUPPRESSED);
    private static final String ENQUEUE = """
            INSERT INTO finding_delta_queue (event_type, tenant_id, component_id, source_tag, dedupe_key)
            SELECT 'RISK_RESCORE', f.tenant_id, f.id, ?, 'risk:' || f.tenant_id || ':' || f.id
              FROM findings f
             WHERE f.status IN ('OPEN', 'SUPPRESSED') %s
            ON CONFLICT (dedupe_key) WHERE status = 'PENDING' DO NOTHING
            """;

    private final JdbcTemplate jdbc;
    private final FindingRepository findings;
    private final RiskPolicyRepository policies;
    private final FindingRiskService risks;
    private final TenantApprovedIntelligenceService approvedIntelligence;
    private final VulnerabilitySourceFilterConfigService sourceSettings;
    private final TenantService tenants;
    private final TenantSchemaExecutionService scoped;
    private final BackgroundTaskExecutionPolicy backgroundTasks;
    private final TransactionTemplate tx;

    public FindingRiskRescoreService(JdbcTemplate jdbc, FindingRepository findings, RiskPolicyRepository policies,
                                     FindingRiskService risks, TenantApprovedIntelligenceService approvedIntelligence,
                                     VulnerabilitySourceFilterConfigService sourceSettings, TenantService tenants,
                                     TenantSchemaExecutionService scoped, BackgroundTaskExecutionPolicy backgroundTasks,
                                     PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.findings = findings;
        this.policies = policies;
        this.risks = risks;
        this.approvedIntelligence = approvedIntelligence;
        this.sourceSettings = sourceSettings;
        this.tenants = tenants;
        this.scoped = scoped;
        this.backgroundTasks = backgroundTasks;
        this.tx = new TransactionTemplate(transactions);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /** Rescores queued findings in the caller's tenant schema and transaction; returns how many changed. */
    @Override
    public int rescore(UUID tenantId, Collection<UUID> findingIds) {
        if (findingIds == null || findingIds.isEmpty()) return 0;
        RiskPolicy policy = currentPolicy();
        Instant now = Instant.now();
        Map<UUID, Vulnerability> effective = new HashMap<>();
        Set<String> enabledSources = null;
        List<Finding> changed = new ArrayList<>();
        for (Finding finding : findings.findAllById(findingIds)) {
            if (!RESCORED.contains(finding.getStatus())) continue;
            Vulnerability vulnerability = finding.getVulnerability();
            if (vulnerability != null) {
                if (enabledSources == null) enabledSources = sourceSettings.enabledSourcesForCorrelation(finding.getTenant());
                Set<String> enabled = enabledSources;
                Vulnerability base = vulnerability;
                vulnerability = effective.computeIfAbsent(base.getId(), ignored -> approvedIntelligence.resolve(base, enabled));
            }
            if (risks.write(finding, risks.evaluate(finding, vulnerability, policy, now), now)) {
                finding.touch();
                changed.add(finding);
            }
        }
        if (!changed.isEmpty()) findings.saveAll(changed);
        return changed.size();
    }

    /** Queues every open or suppressed finding of the current tenant (configuration saved or manual trigger). */
    public int enqueueAllOpen(String sourceTag) {
        return jdbc.update(ENQUEUE.formatted(""), sourceTag);
    }

    /** Queues, in the current tenant, findings whose stored Risk is no longer current; at most {@link #SWEEP_LIMIT}. */
    int enqueueStale() {
        if (TenantContext.getCurrentTenantId() == null || TenantContext.isPlatformContext()) {
            throw new IllegalStateException("The risk sweep requires an explicit tenant context");
        }
        return jdbc.update(ENQUEUE.formatted("""
                AND (f.risk_scored_at IS NULL OR f.risk_context_valid_until <= now()
                     OR f.risk_config_version IS DISTINCT FROM ?)
                 ORDER BY f.id LIMIT %d""".formatted(SWEEP_LIMIT)), "risk-sweep", currentPolicy().getFindingsScoreVersion());
    }

    /** Hourly (UTC) on worker nodes: queues stale Risk in every active tenant. */
    @Scheduled(zone = "UTC", cron = "${app.findings.risk-sweep.cron:0 23 * * * *}")
    public void sweep() {
        if (!backgroundTasks.allowsBackgroundTask("finding-risk.sweep")) return;
        for (Tenant tenant : TenantContext.runAsPlatform(tenants::listActiveTenants)) {
            try {
                int queued = sweepTenant(tenant);
                if (queued > 0) LOG.info("finding_risk_sweep tenant={} queued={}", tenant.getId(), queued);
            } catch (RuntimeException ex) {
                LOG.warn("Risk sweep failed for tenant {}: {}", tenant.getId(), ex.getMessage(), ex);
            }
        }
    }

    /** One tenant's sweep under an explicit tenant context. */
    public int sweepTenant(Tenant tenant) {
        Integer queued = scoped.run(tenant, () -> tx.execute(status -> enqueueStale()));
        return queued == null ? 0 : queued;
    }

    private RiskPolicy currentPolicy() {
        return policies.findTopByOrderByUpdatedAtDesc().orElseGet(RiskPolicy::new);
    }
}
