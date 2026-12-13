package com.prototype.vulnwatch.service.assetidentity;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Re-evaluates host links for every active tenant (asset dedup requirements §8.6). Each tenant runs in its own
 * tenant-scoped transaction (context first, then the transaction); one tenant's failure does not stop the others.
 * {@code app.asset-linking.enabled=false} stops the job platform-wide; a tenant can pause automatic linking through
 * its setting. Does nothing on {@code api} and {@code schema-migrator} nodes.
 *
 * <p>Once per UTC day per tenant it logs {@code asset_linking_summary} with the duplicate ratio (§12.3).
 */
@Component
public class AssetLinkingJob {

    private static final Logger LOG = LoggerFactory.getLogger(AssetLinkingJob.class);

    private final TenantService tenants;
    private final TenantWorkRunner runner;
    private final AssetLinkingService linking;
    private final BackgroundTaskExecutionPolicy backgroundTasks;
    private final boolean enabled;
    private final CanonicalReadService reads;
    private final CanonicalCountRefresher counts;
    private final Map<UUID, LocalDate> lastSummary = new ConcurrentHashMap<>();

    public AssetLinkingJob(TenantService tenants, TenantWorkRunner runner, AssetLinkingService linking,
                           BackgroundTaskExecutionPolicy backgroundTasks, CanonicalReadService reads,
                           CanonicalCountRefresher counts,
                           @Value("${app.asset-linking.enabled:true}") boolean enabled) {
        this.reads = reads;
        this.counts = counts;
        this.tenants = tenants;
        this.runner = runner;
        this.linking = linking;
        this.backgroundTasks = backgroundTasks;
        this.enabled = enabled;
    }

    @Scheduled(zone = "UTC", cron = "${app.asset-linking.cron:0 */10 * * * *}")
    public void run() {
        if (!enabled || !backgroundTasks.allowsBackgroundTask("asset.linking")) return;
        List<Tenant> active = TenantContext.runAsPlatform(tenants::listActiveTenants);
        for (Tenant tenant : active) {
            try {
                runForTenant(tenant);
            } catch (RuntimeException ex) {
                LOG.warn("Asset linking failed for tenant {}: {}", tenant.getId(), ex.getMessage(), ex);
            }
        }
    }

    public AssetLinkingService.Summary runForTenant(Tenant tenant) {
        AssetLinkingService.Summary summary = runner.runScoped(tenant, () -> linking.reconcile(AssetLinkingService.SYSTEM_ACTOR));
        if (summary != null && summary.changed()
                && Boolean.TRUE.equals(runner.runScoped(tenant, () -> reads.isEnabled(CanonicalReadService.Reader.ASSET_COUNTS)))) {
            // Phase 4: affected-asset counts follow the new links.
            counts.refresh(tenant);
        }
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        if (summary != null && !today.equals(lastSummary.put(tenant.getId(), today))) {
            LOG.info("asset_linking_summary tenant={} source_assets={} canonical_assets={} duplicate_ratio={} linked_groups={} "
                            + "open_reviews={} paused={}",
                    tenant.getId(), summary.sourceAssets(), summary.canonicalAssets(),
                    String.format(java.util.Locale.ROOT, "%.4f", summary.duplicateRatio()), summary.linkedGroups(),
                    summary.reviewsOpen(), summary.paused());
        }
        return summary;
    }
}
