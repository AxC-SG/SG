package com.prototype.vulnwatch.service.ownership;

import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The only writer of {@code ownership_effective_cache} and {@code ownership_cache_invalidation} (plan §7.5, design §7).
 *
 * <p>The cache holds each subject's effective result as stable IDs plus the inheritance path the walk visited. Writers
 * of assignments and topology only {@link #enqueue enqueue} the subject they changed. A small change is refreshed as
 * soon as its transaction commits ({@link #refreshNow}): at most {@link #IMMEDIATE_MAX_SUBJECTS} queued subjects and
 * {@code app.ownership.effective-cache.immediate-max-rows} cache rows (default 500; 0 leaves every change to the job), so a manual reassignment shows in owner filters and counts on the next read.
 * Anything larger stays queued for the maintenance job, where {@link #expandBatch} turns a queued subject into
 * invalidations of exactly the rows whose path contains it and {@link #refreshBatch} recomputes invalidated rows from
 * the live {@code ownership_effective_for} walk, both in bounded batches, so a parent change never rewrites its
 * descendants in one transaction.
 *
 * <p>Owner filters, grouping and coverage counts read the cache; a row awaiting refresh shows its previous result, and a
 * linked row with no cache entry yet reads as refreshing. Detail reads, impact previews, ticket routing, notifications
 * and owner snapshots always use the live view. Team names are never cached, so a rename touches nothing here.
 */
@Service
public class OwnershipEffectiveCacheService {

    private static final Logger LOG = LoggerFactory.getLogger(OwnershipEffectiveCacheService.class);

    /** A change that queues more subjects than this is refreshed by the maintenance job, not after commit. */
    static final int IMMEDIATE_MAX_SUBJECTS = 50;

    public record Backlog(long queuedSubjects, long invalidatedRows, long missingRows) {
        public long total() {
            return queuedSubjects + invalidatedRows + missingRows;
        }
    }

    private static final String COMPUTED_COLUMNS = """
            e.ownership_status, CASE WHEN e.ownership_status = 'OWNED' THEN e.owner_team_id END, e.ownership_origin_subject_id,
            e.ownership_assignment_id, a.version, e.inheritance_path, e.inheritance_depth""";

    private final JdbcTemplate jdbc;
    private final TransactionTemplate afterCommitTx;
    /** The most cache rows one after-commit refresh rewrites; a subject whose descendants exceed it is left to the job. */
    private final int immediateMaxRows;

    public OwnershipEffectiveCacheService(JdbcTemplate jdbc, PlatformTransactionManager transactions,
                                          @Value("${app.ownership.effective-cache.immediate-max-rows:500}") int immediateMaxRows) {
        this.jdbc = jdbc;
        this.immediateMaxRows = immediateMaxRows;
        this.afterCommitTx = new TransactionTemplate(transactions);
        this.afterCommitTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /**
     * Records that {@code subjectId}'s effective result, or that of anything inheriting through it, may have changed
     * (one keyed upsert), and refreshes it right after the caller's transaction commits when the change is small.
     */
    @Transactional
    public void enqueue(UUID subjectId, String reason) {
        enqueueAll(List.of(subjectId), reason);
    }

    @Transactional
    public void enqueueAll(Collection<UUID> subjectIds, String reason) {
        if (subjectIds.isEmpty()) return;
        jdbc.update("""
                INSERT INTO ownership_cache_invalidation (tenant_id, subject_id, reason)
                SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid, id, ? FROM unnest(?::uuid[]) AS id
                ON CONFLICT (tenant_id, subject_id) DO UPDATE SET reason = EXCLUDED.reason, enqueued_at = clock_timestamp()
                """, reason, array(subjectIds));
        refreshAfterCommit(subjectIds);
    }

    /**
     * Runs {@link #refreshNow} in its own transaction once the caller's commits, so it sees the committed change. The
     * tenant context of the committing thread is still set, so the new connection selects the same tenant. A failure is
     * logged and never reaches the caller, whose change is already committed; the queued subjects stay for the job.
     */
    private void refreshAfterCommit(Collection<UUID> subjectIds) {
        if (immediateMaxRows <= 0 || subjectIds.size() > IMMEDIATE_MAX_SUBJECTS
                || !TransactionSynchronizationManager.isSynchronizationActive()) return;
        List<UUID> roots = List.copyOf(new LinkedHashSet<>(subjectIds));
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                try {
                    afterCommitTx.executeWithoutResult(status -> refreshNow(roots));
                } catch (RuntimeException ex) {
                    LOG.warn("Ownership cache refresh left to the maintenance job: {}", ex.getClass().getSimpleName());
                }
            }
        });
    }

    /**
     * Refreshes the cache rows of queued {@code roots} now, spending at most {@code immediateMaxRows} rows. For each
     * root still queued and not held by the job: create its own row if it has none, recompute every row whose path
     * contains it, and take it off the queue unless it was re-queued meanwhile. A root that is no longer queued is
     * skipped (the job already expanded it), and so is one whose rows would exceed the remaining budget (it stays queued,
     * and the job expands it in bounded batches). Returns the number of rows recomputed.
     */
    int refreshNow(List<UUID> roots) {
        int budget = immediateMaxRows;
        int recomputed = 0;
        for (UUID root : roots) {
            List<OffsetDateTime> queued = jdbc.query("""
                    SELECT enqueued_at FROM ownership_cache_invalidation WHERE subject_id = ? FOR UPDATE SKIP LOCKED
                    """, (rs, row) -> rs.getObject(1, OffsetDateTime.class), root);
            if (queued.isEmpty()) continue;
            insertMissing(List.of(root));
            List<UUID> rows = jdbc.queryForList("""
                    SELECT subject_id FROM ownership_effective_cache
                     WHERE inheritance_path @> ARRAY[?::uuid] AND role = 'TECHNICAL_OWNER' LIMIT ?
                    """, UUID.class, root, budget + 1);
            if (rows.size() > budget) continue;
            budget -= rows.size();
            recomputed += recompute(rows);
            jdbc.update("DELETE FROM ownership_cache_invalidation WHERE subject_id = ? AND enqueued_at = ?", root, queued.get(0));
        }
        return recomputed;
    }

    /**
     * Expands queued subjects, oldest first, spending at most {@code limit} units of work (one per row created or
     * marked, and at least one per subject). For each subject: create its own row if it has none, then mark the rows
     * whose path contains it and that were last refreshed before it was queued. A subject leaves the queue once
     * nothing is left to mark, unless it was re-queued meanwhile. A return value below {@code limit} means the queue
     * was drained.
     */
    @Transactional
    public int expandBatch(int limit) {
        int work = 0;
        List<UUID> visited = new java.util.ArrayList<>();
        while (work < limit) {
            List<Map.Entry<UUID, OffsetDateTime>> head = jdbc.query("""
                    SELECT subject_id, enqueued_at FROM ownership_cache_invalidation WHERE subject_id <> ALL (?::uuid[])
                     ORDER BY enqueued_at, subject_id LIMIT 1 FOR UPDATE SKIP LOCKED
                    """, (rs, row) -> Map.entry(rs.getObject(1, UUID.class), rs.getObject(2, OffsetDateTime.class)), array(visited));
            if (head.isEmpty()) break;
            UUID root = head.get(0).getKey();
            OffsetDateTime queuedAt = head.get(0).getValue();
            visited.add(root);
            int budget = limit - work;
            int created = insertMissing(List.of(root));
            int marked = jdbc.update("""
                    UPDATE ownership_effective_cache c SET invalidated_at = clock_timestamp()
                     WHERE c.subject_id IN (SELECT subject_id FROM ownership_effective_cache
                                             WHERE inheritance_path @> ARRAY[?::uuid] AND invalidated_at IS NULL AND refreshed_at < ?
                                             LIMIT ?)
                       AND c.role = 'TECHNICAL_OWNER'
                    """, root, queuedAt, budget);
            if (marked < budget) {
                jdbc.update("DELETE FROM ownership_cache_invalidation WHERE subject_id = ? AND enqueued_at = ?", root, queuedAt);
            }
            work += Math.max(1, created + marked);
        }
        return work;
    }

    /** Recomputes up to {@code limit} invalidated rows, oldest first, from the live effective walk. */
    @Transactional
    public int refreshBatch(int limit) {
        return jdbc.update("""
                WITH pick AS (
                    SELECT subject_id FROM ownership_effective_cache WHERE invalidated_at IS NOT NULL AND role = 'TECHNICAL_OWNER'
                     ORDER BY invalidated_at, subject_id LIMIT ? FOR UPDATE SKIP LOCKED
                ), """ + RECOMPUTE_PICKED, limit);
    }

    /** Recomputes the given cache rows from the live walk, waiting for any row the job holds. */
    private int recompute(List<UUID> subjectIds) {
        if (subjectIds.isEmpty()) return 0;
        return jdbc.update("""
                WITH pick AS (
                    SELECT subject_id FROM ownership_effective_cache WHERE subject_id = ANY (?::uuid[]) AND role = 'TECHNICAL_OWNER'
                     ORDER BY subject_id FOR UPDATE
                ), """ + RECOMPUTE_PICKED, array(subjectIds));
    }

    /** Recomputes the rows of the {@code pick} CTE (subject IDs) and clears their invalidation. */
    private static final String RECOMPUTE_PICKED = """
            computed AS (
                SELECT p.subject_id, """ + COMPUTED_COLUMNS + """

                  FROM pick p CROSS JOIN LATERAL ownership_effective_for(p.subject_id) e
                  LEFT JOIN ownership_assignment a ON a.id = e.ownership_assignment_id
            )
            UPDATE ownership_effective_cache c
               SET ownership_status = x.ownership_status, owner_team_id = x.owner_team_id,
                   origin_subject_id = x.ownership_origin_subject_id, assignment_id = x.ownership_assignment_id,
                   origin_assignment_version = x.version, inheritance_path = x.inheritance_path,
                   inheritance_depth = x.inheritance_depth, refreshed_at = clock_timestamp(), invalidated_at = NULL
              FROM computed x (subject_id, ownership_status, owner_team_id, ownership_origin_subject_id, ownership_assignment_id,
                               version, inheritance_path, inheritance_depth)
             WHERE c.subject_id = x.subject_id AND c.role = 'TECHNICAL_OWNER'
            """;

    /**
     * Reconciliation (plan §12.4): queues up to {@code limit} active subjects that have no cache row, e.g. subjects
     * created before the cache was enabled. Returns how many were queued.
     */
    @Transactional
    public int reconcileMissing(int limit) {
        return jdbc.update("""
                INSERT INTO ownership_cache_invalidation (tenant_id, subject_id, reason)
                SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid, s.id, 'REBUILD' FROM ownership_subject s
                 WHERE s.lifecycle_status = 'ACTIVE'
                   AND NOT EXISTS (SELECT 1 FROM ownership_effective_cache c WHERE c.subject_id = s.id AND c.role = 'TECHNICAL_OWNER')
                   AND NOT EXISTS (SELECT 1 FROM ownership_cache_invalidation q WHERE q.subject_id = s.id)
                 LIMIT ?
                ON CONFLICT (tenant_id, subject_id) DO NOTHING
                """, limit);
    }

    /** Outstanding work; zero means every active subject's cached result reflects all recorded changes. */
    @Transactional(readOnly = true)
    public Backlog backlog() {
        Map<String, Object> row = jdbc.queryForMap("""
                SELECT (SELECT count(*) FROM ownership_cache_invalidation) AS queued,
                       (SELECT count(*) FROM ownership_effective_cache WHERE invalidated_at IS NOT NULL) AS invalidated,
                       (SELECT count(*) FROM ownership_subject s WHERE s.lifecycle_status = 'ACTIVE'
                           AND NOT EXISTS (SELECT 1 FROM ownership_effective_cache c
                                            WHERE c.subject_id = s.id AND c.role = 'TECHNICAL_OWNER')) AS missing
                """);
        return new Backlog(num(row.get("queued")), num(row.get("invalidated")), num(row.get("missing")));
    }

    private int insertMissing(List<UUID> subjectIds) {
        return jdbc.update("""
                INSERT INTO ownership_effective_cache (tenant_id, subject_id, ownership_status, owner_team_id, origin_subject_id, assignment_id,
                    origin_assignment_version, inheritance_path, inheritance_depth, refreshed_at)
                SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid, s.id, """ + COMPUTED_COLUMNS + """
                , clock_timestamp()
                  FROM ownership_subject s CROSS JOIN LATERAL ownership_effective_for(s.id) e
                  LEFT JOIN ownership_assignment a ON a.id = e.ownership_assignment_id
                 WHERE s.id = ANY (?::uuid[])
                ON CONFLICT (tenant_id, subject_id, role) DO NOTHING
                """, array(subjectIds));
    }

    private static String array(Collection<UUID> ids) {
        return "{" + ids.stream().map(UUID::toString).collect(Collectors.joining(",")) + "}";
    }

    private static long num(Object value) {
        return value == null ? 0 : ((Number) value).longValue();
    }
}
