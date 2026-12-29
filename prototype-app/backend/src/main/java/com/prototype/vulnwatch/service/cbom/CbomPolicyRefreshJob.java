package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Carries a released rule package, profile or library catalog and platform pauses to every tenant, a bounded number of tenants and jobs per run. */
@Component
public class CbomPolicyRefreshJob {
    private static final Logger LOG = LoggerFactory.getLogger(CbomPolicyRefreshJob.class);

    private final TenantService tenants;
    private final CbomPolicyRefreshService refresh;
    private final BackgroundTaskExecutionPolicy backgroundTasks;
    private final int tenantsPerRun;
    private final int jobsPerRun;

    public CbomPolicyRefreshJob(TenantService tenants, CbomPolicyRefreshService refresh, BackgroundTaskExecutionPolicy backgroundTasks,
                                @Value("${app.cbom.policy-refresh.tenants-per-run:20}") int tenantsPerRun,
                                @Value("${app.cbom.policy-refresh.jobs-per-run:200}") int jobsPerRun) {
        this.tenants = tenants;
        this.refresh = refresh;
        this.backgroundTasks = backgroundTasks;
        this.tenantsPerRun = Math.max(1, tenantsPerRun);
        this.jobsPerRun = Math.max(1, jobsPerRun);
    }

    @Scheduled(fixedDelayString = "${app.cbom.policy-refresh.interval-ms:60000}",
            initialDelayString = "${app.cbom.policy-refresh.initial-delay-ms:60000}")
    public void run() {
        if (!backgroundTasks.allowsBackgroundTask("cbom-policy.refresh")) return;
        // Another order each run, so tenants that keep failing cannot use up every run's limit.
        List<Tenant> active = new ArrayList<>(TenantContext.runAsPlatform(() -> tenants.listActiveTenants()));
        Collections.shuffle(active);
        int refreshed = 0, jobs = 0;
        for (Tenant tenant : active) {
            if (refreshed >= tenantsPerRun || jobs >= jobsPerRun) return;
            try {
                CbomPolicyRefreshService.Outcome outcome = refresh.refresh(tenant, jobsPerRun - jobs);
                if (!outcome.refreshed()) continue;
                refreshed++;
                jobs += outcome.jobsQueued();
                LOG.info("cbom_policy_refresh tenant={} jobs={} complete={}", tenant.getId(), outcome.jobsQueued(), outcome.complete());
            } catch (RuntimeException failure) {
                refreshed++;
                LOG.warn("cbom_policy_refresh tenant={} failed; it retries on the next run", tenant.getId(), failure);
            }
        }
    }
}
