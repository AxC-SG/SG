package com.prototype.vulnwatch.service.ownership;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Maps AI Grid artifacts and systems to canonical ownership subjects (Ownership Release 3, E1) and records the link
 * on the additive {@code ownership_subject_id} columns. An artifact's source object ID is its row ID; a system's is its
 * stable key. Parent edges (all through {@link OwnershipSubjectService}, the only writer of subjects and edges):
 * an artifact hangs under the artifact that contains it ({@code CONTAINS}, {@code CONTAINS_PROJECT},
 * {@code CONTAINS_RESOURCE}) or that it is a version of ({@code VERSION_OF}); an artifact with no container hangs under
 * the system whose current revision accepts it. An edge that would close a cycle or exceed the hop limit is skipped and
 * reported once as a review item; every subject still registers. Edges set by someone else are never changed here.
 */
@Component
public class AiSubjectAdapter {

    static final String ACTOR = "ai-subject-adapter";

    private final JdbcTemplate jdbc;
    private final OwnershipSubjectService subjects;
    private final OwnershipReviewService reviews;

    public AiSubjectAdapter(JdbcTemplate jdbc, OwnershipSubjectService subjects, OwnershipReviewService reviews) {
        this.jdbc = jdbc;
        this.subjects = subjects;
        this.reviews = reviews;
    }

    /** Registers and links subjects for up to {@code limit} artifacts that have none. */
    @Transactional
    public int registerArtifacts(int limit) {
        List<UUID> ids = jdbc.queryForList("""
                SELECT id FROM ai_security_artifacts WHERE ownership_subject_id IS NULL
                 ORDER BY id LIMIT ? FOR UPDATE SKIP LOCKED""", UUID.class, limit);
        for (UUID id : ids) {
            UUID subject = subjects.register("AI_ARTIFACT", id.toString(), "").id();
            jdbc.update("UPDATE ai_security_artifacts SET ownership_subject_id = ? WHERE id = ? AND ownership_subject_id IS NULL", subject, id);
        }
        return ids.size();
    }

    /** Registers and links subjects for up to {@code limit} systems that have none. */
    @Transactional
    public int registerSystems(int limit) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT id, stable_key FROM ai_grid_systems WHERE ownership_subject_id IS NULL
                 ORDER BY id LIMIT ? FOR UPDATE SKIP LOCKED""", limit);
        for (Map<String, Object> row : rows) {
            UUID subject = subjects.register("AI_SYSTEM", (String) row.get("stable_key"), "").id();
            jdbc.update("UPDATE ai_grid_systems SET ownership_subject_id = ? WHERE id = ? AND ownership_subject_id IS NULL", subject, row.get("id"));
        }
        return rows.size();
    }

    /**
     * Brings up to {@code limit} artifact parent edges in line with the current relationships and system revisions:
     * sets or moves them, and retires those whose containment or membership has gone. Returns the number of edges
     * changed. A rejected edge is reported, not counted, and is not retried while its review item stays open.
     */
    @Transactional
    public int syncEdges(int limit) {
        List<Map<String, Object>> pending = jdbc.queryForList("""
                WITH container AS (
                    SELECT DISTINCT ON (child) child, parent FROM (
                        SELECT r.target_artifact_id AS child, r.source_artifact_id AS parent FROM ai_security_relationships r
                         WHERE r.active AND r.relationship_type IN ('CONTAINS','CONTAINS_PROJECT','CONTAINS_RESOURCE')
                        UNION ALL
                        SELECT r.source_artifact_id, r.target_artifact_id FROM ai_security_relationships r
                         WHERE r.active AND r.relationship_type = 'VERSION_OF'
                    ) x WHERE child <> parent ORDER BY child, parent
                ), member AS (
                    SELECT DISTINCT ON (m.artifact_id) m.artifact_id, s.ownership_subject_id AS parent
                      FROM ai_grid_systems s
                      JOIN ai_grid_system_revisions r ON r.system_id = s.id AND r.revision = s.current_revision
                      JOIN ai_grid_system_memberships m ON m.system_revision_id = r.id AND m.valid_until IS NULL
                                                       AND m.membership_state = 'ACCEPTED'
                     WHERE s.status = 'ACTIVE' AND s.ownership_subject_id IS NOT NULL
                     ORDER BY m.artifact_id, s.id
                ), desired AS (
                    SELECT a.ownership_subject_id AS child,
                           CASE WHEN NOT a.active THEN NULL WHEN c.child IS NOT NULL THEN pa.ownership_subject_id ELSE mb.parent END AS parent,
                           (a.active AND c.child IS NOT NULL AND pa.ownership_subject_id IS NULL) AS waiting
                      FROM ai_security_artifacts a
                      LEFT JOIN container c ON c.child = a.id
                      LEFT JOIN ai_security_artifacts pa ON pa.id = c.parent
                      LEFT JOIN member mb ON mb.artifact_id = a.id
                     WHERE a.ownership_subject_id IS NOT NULL
                )
                SELECT d.child, d.parent FROM desired d
                  LEFT JOIN ownership_subject_edge e ON e.child_subject_id = d.child AND e.edge_type = 'OWNERSHIP_PARENT' AND e.status = 'ACTIVE'
                 WHERE NOT d.waiting AND d.parent IS DISTINCT FROM e.parent_subject_id
                   AND (e.id IS NULL OR e.created_by = ?)
                   AND NOT EXISTS (SELECT 1 FROM ownership_review_item ri WHERE ri.state = 'OPEN'
                                      AND ri.dedupe_key = 'ai-edge:' || d.child || ':' || d.parent)
                 ORDER BY d.child LIMIT ?
                """, ACTOR, limit);
        int changed = 0;
        for (Map<String, Object> row : pending) {
            UUID child = (UUID) row.get("child");
            UUID parent = (UUID) row.get("parent");
            if (parent == null) {
                subjects.clearParent(child, ACTOR);
                changed++;
                continue;
            }
            OwnershipSubjectService.ParentResult result = subjects.trySetParent(child, parent, ACTOR);
            if (result == OwnershipSubjectService.ParentResult.SET) {
                changed++;
            } else if (result != OwnershipSubjectService.ParentResult.UNCHANGED) {
                reviews.raise("CONFLICT", "ai-edge:" + child + ":" + parent, child, "AI_GRID",
                        Map.of("detail", "AI_EDGE_REJECTED", "reason", result.name(), "parentSubjectId", parent.toString()));
            }
        }
        return changed;
    }
}
