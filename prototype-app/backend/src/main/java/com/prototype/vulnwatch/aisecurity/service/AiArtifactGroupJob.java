package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantEntitlementService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Periodic reconcile of AI artifact groups (asset dedup requirements §17.4) for every active tenant entitled to
 * {@code ai.security}. Context first, then each tenant's transaction; one tenant's failure does not stop the others.
 * Does nothing on {@code api} and {@code schema-migrator} nodes, or with {@code app.ai-artifact-groups.enabled=false}.
 */
@Component
public class AiArtifactGroupJob {

    private static final Logger LOG = LoggerFactory.getLogger(AiArtifactGroupJob.class);

    private final TenantService tenants;
    private final TenantWorkRunner runner;
    private final AiArtifactGroupService groups;
    private final TenantEntitlementService entitlements;
    private final BackgroundTaskExecutionPolicy backgroundTasks;
    private final boolean enabled;

    public AiArtifactGroupJob(TenantService tenants, TenantWorkRunner runner, AiArtifactGroupService groups,
                              TenantEntitlementService entitlements, BackgroundTaskExecutionPolicy backgroundTasks,
                              @Value("${app.ai-artifact-groups.enabled:true}") boolean enabled) {
        this.tenants = tenants;
        this.runner = runner;
        this.groups = groups;
        this.entitlements = entitlements;
        this.backgroundTasks = backgroundTasks;
        this.enabled = enabled;
    }

    @Scheduled(zone = "UTC", cron = "${app.ai-artifact-groups.cron:0 5/10 * * * *}")
    public void run() {
        if (!enabled || !backgroundTasks.allowsBackgroundTask("ai.artifact.groups")) return;
        List<Tenant> active = TenantContext.runAsPlatform(tenants::listActiveTenants);
        for (Tenant tenant : active) {
            try {
                boolean entitled = TenantContext.runAsPlatform(
                        () -> entitlements.isEnabled(tenant, TenantEntitlementService.AI_SECURITY));
                if (!entitled) continue;
                runner.runScoped(tenant, (java.util.function.Supplier<AiArtifactGroupService.Summary>) groups::reconcile);
            } catch (RuntimeException ex) {
                LOG.warn("AI artifact grouping failed for tenant {}: {}", tenant.getId(), ex.getMessage(), ex);
            }
        }
    }
}
