package com.prototype.vulnwatch.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Service
public class BomEvaluationWorker {
    private static final Logger LOG=LoggerFactory.getLogger(BomEvaluationWorker.class);
    private final TenantService tenants;
    private final TenantSchemaExecutionService schemas;
    private final BomEvaluationService evaluations;
    private final BackgroundTaskExecutionPolicy background;
    private final JdbcTemplate jdbc;
    public BomEvaluationWorker(TenantService tenants,TenantSchemaExecutionService schemas,
            BomEvaluationService evaluations,BackgroundTaskExecutionPolicy background,JdbcTemplate jdbc) {
        this.tenants=tenants;this.schemas=schemas;this.evaluations=evaluations;this.background=background;this.jdbc=jdbc;
    }
    @Scheduled(fixedDelayString="${app.bom.evaluation.poll-ms:3000}")
    public void poll() {
        if(!background.allowsBackgroundTask("bom-evaluation")) return;
        TenantContext.runAsPlatform(() -> {
            for(var tenant:tenants.listActiveTenants()) {
                if(!background.allowsBackgroundTask("bom-evaluation-batch")) break;
                try { schemas.run(tenant,() -> {
                    if(jdbc.queryForObject("select to_regclass('bom_evaluation_jobs') is not null",Boolean.class)!=Boolean.TRUE) return;
                    evaluations.scheduleDue(tenant);
                    long deadline=System.nanoTime()+java.time.Duration.ofSeconds(2).toNanos();
                    for(int batch=0;batch<4 && System.nanoTime()<deadline;batch++) {
                        if(!evaluations.batch(tenant)) break;
                    }
                }); } catch(RuntimeException failure) {
                    LOG.warn("BOM evaluation unavailable tenant={} category={}",tenant.getId(),failure.getClass().getSimpleName());
                }
            }
            return null;
        });
    }
}
