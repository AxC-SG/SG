package com.prototype.vulnwatch.service.ownership;

import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.TenantContext;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Anomaly hold and approval for the AI Grid ownership producer, mirroring the cloud path in
 * {@link CloudOwnershipSourceService}. A run that trips the anomaly gate pauses the tenant's {@code AI_GRID} source and
 * raises one PRODUCER_ANOMALY item. An admin approves through the existing review endpoint: resolving the item resumes
 * the source with a one-time approval that the next run consumes, so it applies the reviewed changes once without the
 * gate. Dismissing the item resumes the source without approval, so the next run is judged again.
 */
@Service
public class AiGridOwnershipSourceService {

    static final String SOURCE_KIND = AiGridOwnershipProducer.SOURCE_KIND;
    static final String ANOMALY_DEDUPE_KEY = "PRODUCER_ANOMALY|" + SOURCE_KIND + "|AI_GRID";
    static final String ANOMALY_APPROVED = CloudOwnershipSourceService.ANOMALY_APPROVED;
    private static final String RESUMED = "Resumed by an administrator";

    private final JdbcTemplate jdbc;
    private final OwnershipReviewService reviews;
    private final OwnershipResolutionService resolution;
    private final AuditEventService audit;

    public AiGridOwnershipSourceService(JdbcTemplate jdbc, OwnershipReviewService reviews, OwnershipResolutionService resolution,
                                        AuditEventService audit) {
        this.jdbc = jdbc;
        this.reviews = reviews;
        this.resolution = resolution;
        this.audit = audit;
    }

    /** Called by the producer when a run tripped the anomaly gate: the source stops until an admin reviews it. */
    @Transactional
    public void pauseForAnomaly() {
        setKillSwitch("PAUSED", "ANOMALY AI_GRID", AiGridOwnershipProducer.ACTOR);
        resolution.enqueueSubjectsOfSource(SOURCE_KIND);
        audit.record("ownership.ai_grid_producer.anomaly_paused", "ownership_source", SOURCE_KIND,
                OwnershipEvents.json(Map.of("source", SOURCE_KIND)));
    }

    /** True once after an admin approved an anomaly; the approval is consumed by the run that reads it. */
    @Transactional
    public boolean consumeAnomalyApproval() {
        UUID tenant = requireTenant();
        return TenantContext.runAsPlatform(() -> jdbc.update("""
                UPDATE platform.ownership_kill_switches SET reason = ?, updated_at = now()
                 WHERE source_kind = ? AND tenant_id = ? AND state = 'ACTIVE' AND reason = ?
                """, RESUMED, SOURCE_KIND, tenant, ANOMALY_APPROVED)) > 0;
    }

    /**
     * Closes a review item for the review endpoint. Closing the AI Grid anomaly item resumes the source: RESOLVED is the
     * approval, DISMISSED resumes without one. Other items just close.
     */
    @Transactional
    public void closeReviewItem(UUID id, String state, String note, String actor) {
        Optional<OwnershipReviewService.ReviewItem> item = reviews.list("OPEN", "PRODUCER_ANOMALY", 200, 0).stream()
                .filter(i -> i.id().equals(id) && SOURCE_KIND.equals(i.sourceKind())).findFirst();
        reviews.close(id, state, note, actor);
        if (item.isEmpty()) return;
        boolean approved = "RESOLVED".equals(state);
        boolean wasPaused = isPaused();
        if (wasPaused) {
            setKillSwitch("ACTIVE", approved ? ANOMALY_APPROVED : RESUMED, actor);
            resolution.enqueueSubjectsOfSource(SOURCE_KIND);
        }
        audit.record("ownership.ai_grid_producer.anomaly_reviewed", "ownership_source", SOURCE_KIND,
                OwnershipEvents.json(Map.of("source", SOURCE_KIND, "anomalyApproved", approved && wasPaused)));
    }

    private boolean isPaused() {
        UUID tenant = requireTenant();
        List<String> reasons = TenantContext.runAsPlatform(() -> jdbc.queryForList("""
                SELECT reason FROM platform.ownership_kill_switches WHERE source_kind = ? AND tenant_id = ? AND state = 'PAUSED'
                """, String.class, SOURCE_KIND, tenant));
        return reasons.stream().anyMatch(r -> r != null && r.startsWith("ANOMALY"));
    }

    private void setKillSwitch(String state, String reason, String actor) {
        UUID tenant = requireTenant();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_kill_switches (id, source_kind, tenant_id, state, reason, updated_by, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, now())
                ON CONFLICT (source_kind, COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid))
                DO UPDATE SET state = EXCLUDED.state, reason = EXCLUDED.reason, updated_by = EXCLUDED.updated_by, updated_at = now()
                """, UUID.randomUUID(), SOURCE_KIND, tenant, state, reason, actor));
    }

    private static UUID requireTenant() {
        UUID tenant = TenantContext.getCurrentTenantId();
        if (tenant == null) throw new IllegalStateException("AI Grid ownership source changes require a tenant context");
        return tenant;
    }
}
