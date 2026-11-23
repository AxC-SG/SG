package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.CampaignRepository;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Expires campaign exceptions (Phase 0C §3.5). Every 15 minutes (UTC) on worker nodes it sets APPROVED exceptions whose
 * {@code expires_at} has passed to EXPIRED and writes one {@code EXCEPTION_EXPIRED} activity per affected campaign. The
 * classifier counts only APPROVED exceptions, so the member returns to its open outcome with no ledger write. Activity
 * text carries counts only, never an exception's title or justification.
 *
 * <p>Each tenant runs in its own tenant-scoped transaction opened after the explicit tenant context; the per-tenant
 * body refuses to run without one.
 */
@Component
public class CampaignExceptionExpiryJob {

    private static final Logger LOG = LoggerFactory.getLogger(CampaignExceptionExpiryJob.class);

    private final TenantService tenants;
    private final TenantSchemaExecutionService scoped;
    private final CampaignService campaigns;
    private final CampaignRepository campaignRepository;
    private final JdbcTemplate jdbc;
    private final BackgroundTaskExecutionPolicy backgroundTasks;
    private final TransactionTemplate tx;

    public CampaignExceptionExpiryJob(TenantService tenants, TenantSchemaExecutionService scoped, CampaignService campaigns,
                                      CampaignRepository campaignRepository, JdbcTemplate jdbc,
                                      BackgroundTaskExecutionPolicy backgroundTasks, PlatformTransactionManager transactions) {
        this.tenants = tenants;
        this.scoped = scoped;
        this.campaigns = campaigns;
        this.campaignRepository = campaignRepository;
        this.jdbc = jdbc;
        this.backgroundTasks = backgroundTasks;
        this.tx = new TransactionTemplate(transactions);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @Scheduled(zone = "UTC", cron = "${app.campaigns.exception-expiry.cron:0 */15 * * * *}")
    public void run() {
        if (!backgroundTasks.allowsBackgroundTask("campaign.exception-expiry")) return;
        List<Tenant> active = TenantContext.runAsPlatform(tenants::listActiveTenants);
        for (Tenant tenant : active) {
            try {
                expireForTenant(tenant);
            } catch (RuntimeException ex) {
                LOG.warn("Campaign exception expiry failed for tenant {}: {}", tenant.getId(), ex.getMessage(), ex);
            }
        }
    }

    /** One tenant's pass under an explicit tenant context; returns the exceptions expired. */
    public int expireForTenant(Tenant tenant) {
        Integer expired = scoped.run(tenant, () -> tx.execute(status -> expireInCurrentTenant()));
        return expired == null ? 0 : expired;
    }

    /** Fails closed: never runs without an explicit tenant context, so it cannot touch an unscoped schema. */
    int expireInCurrentTenant() {
        if (TenantContext.getCurrentTenantId() == null || TenantContext.getCurrentSchemaName() == null || TenantContext.isPlatformContext()) {
            throw new IllegalStateException("Campaign exception expiry requires an explicit tenant context");
        }
        List<Map<String, Object>> rows = jdbc.queryForList("""
                UPDATE campaign_exceptions SET status = 'EXPIRED', updated_at = now()
                 WHERE status = 'APPROVED' AND expires_at IS NOT NULL AND expires_at < now()
                RETURNING campaign_id
                """);
        Map<UUID, Integer> perCampaign = new LinkedHashMap<>();
        for (Map<String, Object> row : rows) perCampaign.merge((UUID) row.get("campaign_id"), 1, Integer::sum);
        perCampaign.forEach((campaignId, count) -> campaignRepository.findById(campaignId).ifPresent(campaign ->
                campaigns.recordActivity(campaign, "system", "EXCEPTION_EXPIRED",
                        count + " approved exception" + (count == 1 ? "" : "s") + " expired.")));
        return rows.size();
    }
}
