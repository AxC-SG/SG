package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.service.TenantService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Nightly application readiness reconcile (plan B4, B8): recomputes the oldest readiness rows of each tenant (evidence
 * ages every day, and applications without a CBOM get their first row here), then records the day's snapshot per
 * department and state for the trend.
 */
@Service
public class CbomReadinessReconcileJob {
    private static final Logger LOG = LoggerFactory.getLogger(CbomReadinessReconcileJob.class);

    public record TenantRun(int recomputed, int snapshotRows) { }

    private final CbomApplicationReadinessService readiness;
    private final JdbcTemplate jdbc;
    private final TenantService tenants;
    private final TenantSchemaExecutionService schemas;
    private final TransactionTemplate transactions;
    private BackgroundTaskExecutionPolicy policy = BackgroundTaskExecutionPolicy.allowAll();

    public CbomReadinessReconcileJob(CbomApplicationReadinessService readiness, JdbcTemplate jdbc, TenantService tenants,
                                     TenantSchemaExecutionService schemas, TransactionTemplate transactions) {
        this.readiness = readiness;
        this.jdbc = jdbc;
        this.tenants = tenants;
        this.schemas = schemas;
        this.transactions = transactions;
    }

    @org.springframework.beans.factory.annotation.Autowired
    public void setBackgroundTaskExecutionPolicy(BackgroundTaskExecutionPolicy value) {
        policy = value == null ? BackgroundTaskExecutionPolicy.allowAll() : value;
    }

    @Scheduled(cron = "${app.cbom.readiness.reconcile-cron:0 20 3 * * *}", zone = "UTC")
    public void scheduledRun() {
        if (!policy.allowsBackgroundTask("cbom-readiness.reconcile")) return;
        for (Tenant tenant : TenantContext.runAsPlatform(() -> tenants.listActiveTenants())) {
            try {
                run(tenant);
            } catch (RuntimeException failure) {
                LOG.warn("CBOM readiness reconcile failed for tenant {}: {}", tenant.getId(), failure.getMessage());
            }
        }
    }

    /** One tenant; tenant context is established before each transaction. */
    public TenantRun run(Tenant tenant) {
        Integer recomputed = schemas.run(tenant, () -> transactions.execute(tx -> readiness.recomputeAll(tenant)));
        Integer rows = schemas.run(tenant, () -> transactions.execute(tx -> snapshot(tenant)));
        return new TenantRun(recomputed == null ? 0 : recomputed, rows == null ? 0 : rows);
    }

    /** Today's counts per department and state replace any earlier run of the same day. */
    int snapshot(Tenant tenant) {
        jdbc.update("delete from cbom_readiness_snapshots where tenant_id = ? and snapshot_date = current_date", tenant.getId());
        return jdbc.update("""
                insert into cbom_readiness_snapshots (tenant_id, snapshot_date, department, state, applications, hndl_exposed)
                select r.tenant_id, current_date, coalesce(a.department, ''), r.state, count(*), count(*) filter (where r.hndl_exposed)
                  from cbom_application_readiness r
                  join assets a on a.id = r.asset_id and a.tenant_id = r.tenant_id
                 where r.tenant_id = ? and a.state = 'ACTIVE'
                 group by r.tenant_id, coalesce(a.department, ''), r.state
                """, tenant.getId());
    }
}
