package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Carries catalog changes (new version, pause, resume, retire) to every tenant shortly after they happen. */
@Component
public class AiGridPolicyRolloutJob {
    private static final Logger LOG = LoggerFactory.getLogger(AiGridPolicyRolloutJob.class);
    private final TenantService tenants;
    private final AiGridPolicySwitchService policies;
    private final BackgroundTaskExecutionPolicy backgroundTasks;

    public AiGridPolicyRolloutJob(TenantService tenants, AiGridPolicySwitchService policies,
                                  BackgroundTaskExecutionPolicy backgroundTasks) {
        this.tenants = tenants;
        this.policies = policies;
        this.backgroundTasks = backgroundTasks;
    }

    @Scheduled(fixedDelayString = "${app.ai-security.grid.policy-rollout-poll-ms:30000}",
            initialDelayString = "${app.ai-security.grid.policy-rollout-initial-delay-ms:15000}")
    public void run() {
        if (!backgroundTasks.allowsBackgroundTask("ai-grid.policy-rollout")) return;
        for (Tenant tenant : tenants.listActiveTenants()) {
            try {
                int changed = policies.reconcile(tenant);
                if (changed > 0) LOG.info("ai_policy_rollout tenant={} policies={}", tenant.getId(), changed);
            } catch (RuntimeException error) {
                LOG.warn("ai_policy_rollout tenant={} failed; it retries on the next run", tenant.getId(), error);
            }
        }
    }
}
