package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.BomIngestionRecord;
import com.prototype.vulnwatch.domain.BomStatus;
import com.prototype.vulnwatch.domain.BomType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.BomIngestionRecordRepository;
import com.prototype.vulnwatch.repo.CbomAssessmentRunRepository;
import com.prototype.vulnwatch.service.IngestionJobService;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Queues CBOM_ASSESSMENT jobs for a tenant's active CBOMs that have no assessment under the
 * live rule package and profile version and are not already queued or running. Used by the policy
 * refresh; repeated calls never duplicate queued work. Must not be called inside a transaction.
 */
@Service
public class CbomReassessmentEnqueuer {

    public static final int MAX_LIMIT = 5000;

    private final BomIngestionRecordRepository boms;
    private final CbomAssessmentRunRepository runs;
    private final CbomRulePackageService packages;
    private final CbomPolicySnapshotService policy;
    private final IngestionJobService jobs;
    private final TenantSchemaExecutionService schemas;
    private final TransactionTemplate transactions;
    private final CbomOperationsMetrics metrics;

    public CbomReassessmentEnqueuer(BomIngestionRecordRepository boms, CbomAssessmentRunRepository runs,
            CbomRulePackageService packages, CbomPolicySnapshotService policy, IngestionJobService jobs, TenantSchemaExecutionService schemas,
            TransactionTemplate transactions, CbomOperationsMetrics metrics) {
        this.boms = boms;
        this.runs = runs;
        this.packages = packages;
        this.policy = policy;
        this.jobs = jobs;
        this.schemas = schemas;
        this.transactions = transactions;
        this.metrics = metrics;
    }

    /** Enqueues at most {@code limit} unassessed, idle CBOMs and returns how many were queued. */
    public int enqueue(Tenant tenant, String requestedBy, int limit) {
        int bounded = Math.max(1, Math.min(MAX_LIMIT, limit));
        Set<String> busy = new java.util.HashSet<>(jobs.assetIdentifiersByTypeAndStatus(
                tenant, IngestionJobService.JOB_TYPE_CBOM_ASSESSMENT, IngestionJobService.STATUS_QUEUED));
        busy.addAll(jobs.assetIdentifiersByTypeAndStatus(
                tenant, IngestionJobService.JOB_TYPE_CBOM_ASSESSMENT, IngestionJobService.STATUS_RUNNING));
        List<UUID> candidates = schemas.run(tenant, () -> transactions.execute(tx -> {
            CbomRulePackageService.EffectivePackage pkg = packages.effective(tenant);
            CbomPolicySnapshotService.Snapshot used = policy.current(tenant);
            Set<UUID> assessed = runs.findAssessedBomIds(tenant.getId(), pkg.digest(), pkg.evaluatorVersion(),
                    used.profileId(), used.profileVersion());
            return boms.findByTenant_IdAndStatus(tenant.getId(), BomStatus.ACTIVE).stream()
                    .filter(bom -> bom.getBomType() == BomType.CBOM)
                    .map(BomIngestionRecord::getId)
                    .filter(id -> !assessed.contains(id) && !busy.contains(id.toString()))
                    .sorted()
                    .toList();
        }));
        int enqueued = 0;
        for (UUID bomId : candidates) {
            if (enqueued >= bounded) break;
            var accepted = jobs.enqueueCbomAssessmentJob(tenant, bomId, requestedBy);
            if (accepted != null && !accepted.existingJob()) enqueued++;
        }
        metrics.recordReassessmentEnqueued(enqueued);
        return enqueued;
    }
}
