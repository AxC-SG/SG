package com.prototype.vulnwatch.service.ownership;

import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.Domain;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.State;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The finding-adapter registry (Phase 0B §3.5, §3.6): maps each finding kind to its adapter and is the only writer of
 * {@code findings.ownership_subject_id}.
 *
 * <ul>
 *   <li>{@code VULNERABILITY} v1 ({@code CORE}): the affected asset's subject.</li>
 *   <li>{@code VULNERABILITY} v2 ({@code CORE} + {@code CLOUD_BOM}): the active occurrence subject of
 *       {@code findings.component_id} when that component sits on the finding's asset; otherwise v1.</li>
 *   <li>{@code CRYPTO} v1 ({@code CLOUD_BOM}): the active occurrence subject of the CBOM component named in the
 *       finding's evidence; {@code UNOWNED}/{@code SUBJECT_PENDING} without one, never a package or identity.</li>
 *   <li>{@code AI_POSTURE} / {@code AI_EXPOSURE} {@code ai-v1} ({@code AI_GRID}, Ownership Release 3 E2): posture links
 *       the PRIMARY {@code ARTIFACT} or {@code SYSTEM} row, exposure the AFFECTED {@code AI_SYSTEM} row, each mapped to
 *       the AI row's {@code ownership_subject_id}. The exposure path and its ENTRY_POINT / ROOT_CAUSE artifacts explain
 *       a finding and are never its subject. With several targets whose effective owners differ the finding is a
 *       CONFLICT and stays unlinked; a finding links only when every target row has a registered subject (otherwise
 *       {@code SUBJECT_PENDING}, so a later owner difference is still detected); with one owner the first target in stable order wins. Nothing links while
 *       {@code AI_GRID} is LEGACY. AI-BOM VULNERABILITY findings stay with the CORE adapters.</li>
 * </ul>
 *
 * Nothing here writes an occurrence subject while {@code CLOUD_BOM} is not CANONICAL; in DARK v2 only feeds the
 * comparison report. Selection is deterministic, so every write is idempotent and no adapter version is stored.
 */
@Service
public class FindingSubjectAdapterRegistry {

    public enum Outcome { CANONICAL_SUBJECT, UNOWNED, CONFLICT }

    public record Selection(String findingKind, String adapter, Outcome outcome, UUID subjectId, String reason) { }

    /** AI findings the job could still link ({@code unlinked}) and those held back as CONFLICT ({@code conflicts}). */
    public record AiLinkBacklog(long unlinked, long conflicts) { }

    /** The §3.6 dark comparison: v2 must change no effective owner before the CLOUD_BOM switch. */
    public record DarkReport(String cloudBomState, long vulnerabilityFindings, long wouldMoveToOccurrence, Map<String, Long> stayOnAsset,
                             long effectiveOwnerChanges, long cryptoFindings, long cryptoWithSubject, long cryptoSubjectPending) {
        public boolean passed() {
            return effectiveOwnerChanges == 0;
        }
    }

    /** v2's target for a VULNERABILITY finding {@code f}: the component's active occurrence on the same asset, else the asset. */
    private static final String V2_TARGET = """
            COALESCE((SELECT s.id FROM inventory_components ic JOIN ownership_subject s ON s.id = ic.ownership_subject_id
                       WHERE ic.id = f.component_id AND ic.asset_id = f.asset_id AND s.lifecycle_status = 'ACTIVE'),
                     (SELECT a.ownership_subject_id FROM assets a WHERE a.id = f.asset_id))""";

    /** CRYPTO v1's target for finding {@code f}: the CBOM component's active occurrence, or null. */
    private static final String CRYPTO_TARGET = """
            (SELECT s.id FROM cbom_components cc JOIN ownership_subject s ON s.id = cc.ownership_subject_id
              WHERE cc.id = NULLIF(f.evidence ->> 'cbomComponentId', '')::uuid AND s.lifecycle_status = 'ACTIVE')""";

    private static final String AI_KINDS = "('AI_POSTURE','AI_EXPOSURE')";

    /** More than one target subject, and their effective owners differ. */
    private static final String AI_CONFLICT = "(pending = 0 AND targets > 1 AND owners > 1)";

    /**
     * Targets per AI finding that matches {@code where}: posture reads PRIMARY ARTIFACT / SYSTEM rows, exposure the
     * AFFECTED AI_SYSTEM row (never its EXPOSURE_PATH, ENTRY_POINT or ROOT_CAUSE rows). {@code first_sid} is the first
     * target with an active subject in stable order. Findings with no target row do not appear.
     */
    private static String aiTargets(String where) {
        return """
                WITH tg AS (
                    SELECT f.id AS finding_id, os.id AS sid, fs.created_at AS at, fs.id AS fs_id,
                           COALESCE(ea.ownership_status, 'UNOWNED') || ':' || COALESCE(ea.owner_team_id::text, '') AS owner_key
                      FROM findings f
                      JOIN finding_subjects fs ON fs.finding_id = f.id
                       AND ((f.finding_kind = 'AI_POSTURE' AND fs.subject_role = 'PRIMARY' AND fs.subject_type IN ('ARTIFACT', 'SYSTEM'))
                         OR (f.finding_kind = 'AI_EXPOSURE' AND fs.subject_role = 'AFFECTED' AND fs.subject_type = 'AI_SYSTEM'))
                      LEFT JOIN ai_security_artifacts a ON fs.subject_type = 'ARTIFACT' AND a.id = fs.subject_id
                      LEFT JOIN ai_grid_systems s ON fs.subject_type IN ('SYSTEM', 'AI_SYSTEM') AND s.id = fs.subject_id
                      LEFT JOIN ownership_subject os ON os.id = COALESCE(a.ownership_subject_id, s.ownership_subject_id)
                                                    AND os.lifecycle_status = 'ACTIVE'
                      LEFT JOIN ownership_effective_assignment ea ON ea.subject_id = os.id
                     WHERE """ + " " + where + """
                ), per AS (
                    SELECT finding_id, count(DISTINCT sid) AS targets, count(*) FILTER (WHERE sid IS NULL) AS pending,
                           count(DISTINCT owner_key) FILTER (WHERE sid IS NOT NULL) AS owners,
                           (array_agg(sid ORDER BY at, fs_id) FILTER (WHERE sid IS NOT NULL))[1] AS first_sid
                      FROM tg GROUP BY finding_id
                )
                """;
    }

    private final JdbcTemplate jdbc;
    private final InventorySubjectAdapter assets;
    private final OwnershipAuthorityService authority;
    private final OwnershipEvents events;

    public FindingSubjectAdapterRegistry(JdbcTemplate jdbc, InventorySubjectAdapter assets, OwnershipAuthorityService authority,
                                         OwnershipEvents events) {
        this.jdbc = jdbc;
        this.assets = assets;
        this.authority = authority;
        this.events = events;
    }

    /** The adapter's selection for one finding, without writing. */
    @Transactional(readOnly = true)
    public Selection select(UUID findingId) {
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT finding_kind, asset_id FROM findings WHERE id = ?", findingId);
        if (rows.isEmpty()) return new Selection(null, null, Outcome.UNOWNED, null, "FINDING_NOT_FOUND");
        String kind = (String) rows.get(0).get("finding_kind");
        boolean cloudBom = authority.stateFor(Domain.CLOUD_BOM) == State.CANONICAL;
        return switch (kind) {
            case "VULNERABILITY" -> {
                UUID asset = (UUID) rows.get(0).get("asset_id");
                if (asset == null) yield new Selection(kind, "vulnerability-v1", Outcome.UNOWNED, null, "NO_ASSET");
                if (cloudBom) {
                    UUID target = jdbc.queryForObject("SELECT " + V2_TARGET + " FROM findings f WHERE f.id = ?", UUID.class, findingId);
                    if (target != null) yield new Selection(kind, "vulnerability-v2", Outcome.CANONICAL_SUBJECT, target, null);
                }
                Optional<UUID> subject = assets.subjectForAsset(asset);
                yield subject.map(s -> new Selection(kind, "vulnerability-v1", Outcome.CANONICAL_SUBJECT, s, null))
                        .orElseGet(() -> new Selection(kind, "vulnerability-v1", Outcome.UNOWNED, null, "NO_ASSET_SUBJECT"));
            }
            case "CRYPTO" -> {
                if (!cloudBom) yield new Selection(kind, "crypto-v1", Outcome.UNOWNED, null, "LEGACY_PENDING_MIGRATION");
                UUID target = jdbc.queryForObject("SELECT " + CRYPTO_TARGET + " FROM findings f WHERE f.id = ?", UUID.class, findingId);
                yield target == null ? new Selection(kind, "crypto-v1", Outcome.UNOWNED, null, "SUBJECT_PENDING")
                        : new Selection(kind, "crypto-v1", Outcome.CANONICAL_SUBJECT, target, null);
            }
            case "AI_POSTURE", "AI_EXPOSURE" -> aiSelection(kind, findingId);
            default -> new Selection(kind, null, Outcome.UNOWNED, null, "NO_ADAPTER");
        };
    }

    private Selection aiSelection(String kind, UUID findingId) {
        if (authority.stateFor(Domain.AI_GRID) == State.LEGACY) {
            return new Selection(kind, "ai-v1", Outcome.UNOWNED, null, "LEGACY_PENDING_MIGRATION");
        }
        List<Map<String, Object>> rows = jdbc.queryForList(aiTargets("f.id = ?") + "SELECT targets, owners, pending, first_sid FROM per", findingId);
        if (rows.isEmpty()) return new Selection(kind, "ai-v1", Outcome.UNOWNED, null, "NO_TARGET");
        Map<String, Object> row = rows.get(0);
        if (row.get("first_sid") == null || number(row, "pending") > 0) {
            return new Selection(kind, "ai-v1", Outcome.UNOWNED, null, "SUBJECT_PENDING");
        }
        if (number(row, "targets") > 1 && number(row, "owners") > 1) {
            return new Selection(kind, "ai-v1", Outcome.CONFLICT, null, "MULTIPLE_PRIMARY_TARGETS");
        }
        return new Selection(kind, "ai-v1", Outcome.CANONICAL_SUBJECT, (UUID) row.get("first_sid"), null);
    }

    /**
     * The finding's canonical subject, linked on first use. VULNERABILITY findings link in DARK and CANONICAL (v1 until
     * CLOUD_BOM is CANONICAL); CRYPTO findings link only once CLOUD_BOM is CANONICAL.
     */
    @Transactional
    public Optional<UUID> subjectForFinding(UUID findingId) {
        List<UUID> linked = jdbc.queryForList("SELECT ownership_subject_id FROM findings WHERE id = ?", UUID.class, findingId);
        if (!linked.isEmpty() && linked.get(0) != null) return Optional.of(linked.get(0));
        Selection selection = select(findingId);
        if (selection.outcome() != Outcome.CANONICAL_SUBJECT) return Optional.empty();
        jdbc.update("UPDATE findings SET ownership_subject_id = ? WHERE id = ? AND ownership_subject_id IS NULL", selection.subjectId(), findingId);
        return Optional.of(selection.subjectId());
    }

    /**
     * Link on demand (post-merge review, item 3): links the given unlinked findings before a caller snapshots or routes
     * their owner, so a finding the maintenance job has not reached yet is not recorded as UNOWNED. Same rules as the job
     * and {@link #select}: VULNERABILITY findings link once CORE has left LEGACY or CLOUD_BOM is CANONICAL (v2 then), and
     * their unlinked assets are registered first; CRYPTO findings link only once CLOUD_BOM is CANONICAL. Only rows with
     * no subject are written, and rows another transaction holds are skipped rather than waited on, so this is idempotent
     * and cannot deadlock with {@link OwnershipMaintenanceJob}. Joins the caller's transaction; returns how many were linked.
     */
    @Transactional
    public int linkFindings(List<UUID> findingIds) {
        if (findingIds.isEmpty()) return 0;
        boolean cloudBom = authority.stateFor(Domain.CLOUD_BOM) == State.CANONICAL;
        boolean vulnerabilities = cloudBom || authority.stateFor(Domain.CORE) != State.LEGACY;
        boolean ai = authority.stateFor(Domain.AI_GRID) != State.LEGACY;
        int linked = vulnerabilities ? linkCoreFindings(findingIds, cloudBom) : 0;
        return ai ? linked + linkAiFindings(findingIds) : linked;
    }

    private int linkCoreFindings(List<UUID> findingIds, boolean cloudBom) {
        String kinds = cloudBom ? "('VULNERABILITY','CRYPTO')" : "('VULNERABILITY')";
        // Joined to unnest() rather than "id = ANY (array)": with stale statistics the planner checks ANY row by row.
        List<Map<String, Object>> locked = jdbc.queryForList("SELECT f.id, f.finding_kind, f.asset_id FROM findings f"
                + " JOIN unnest(?::uuid[]) AS ids(id) ON ids.id = f.id"
                + " WHERE f.ownership_subject_id IS NULL AND f.finding_kind IN " + kinds
                + " ORDER BY f.id FOR UPDATE OF f SKIP LOCKED", uuidArray(findingIds));
        if (locked.isEmpty()) return 0;
        List<UUID> assetIds = locked.stream().filter(r -> "VULNERABILITY".equals(r.get("finding_kind")) && r.get("asset_id") != null)
                .map(r -> (UUID) r.get("asset_id")).distinct().toList();
        assets.linkAssets(assetIds);
        String ids = uuidArray(locked.stream().map(r -> (UUID) r.get("id")).toList());
        String vulnerabilityTarget = cloudBom ? V2_TARGET : "(SELECT a.ownership_subject_id FROM assets a WHERE a.id = f.asset_id)";
        int linked = linkTo(vulnerabilityTarget, "f.finding_kind = 'VULNERABILITY' AND f.asset_id IS NOT NULL", ids);
        if (cloudBom) linked += linkTo(CRYPTO_TARGET, "f.finding_kind = 'CRYPTO'", ids);
        return linked;
    }

    /** AI_POSTURE / AI_EXPOSURE among {@code findingIds}; the caller has checked that AI_GRID is not LEGACY. */
    private int linkAiFindings(List<UUID> findingIds) {
        List<UUID> locked = jdbc.queryForList("SELECT f.id FROM findings f JOIN unnest(?::uuid[]) AS ids(id) ON ids.id = f.id"
                + " WHERE f.ownership_subject_id IS NULL AND f.finding_kind IN " + AI_KINDS
                + " ORDER BY f.id FOR UPDATE OF f SKIP LOCKED", UUID.class, uuidArray(findingIds));
        if (locked.isEmpty()) return 0;
        return linkAi("f.id IN (SELECT ids.id FROM unnest(?::uuid[]) AS ids(id))", locked.size(), uuidArray(locked));
    }

    /**
     * Links up to {@code limit} unlinked AI findings whose target resolves to one owner; conflicts and findings without a
     * registered target subject are left alone. Candidates are limited to linkable ones so they cannot block the batch.
     */
    private int linkAi(String candidates, int limit, Object... args) {
        Object[] params = java.util.Arrays.copyOf(args, args.length + 1);
        params[args.length] = limit;
        return jdbc.update(aiTargets("f.ownership_subject_id IS NULL AND f.finding_kind IN " + AI_KINDS + " AND " + candidates) + """
                , pick AS (
                    SELECT finding_id, first_sid FROM per WHERE first_sid IS NOT NULL AND pending = 0 AND NOT """ + " " + AI_CONFLICT + """
                     ORDER BY finding_id LIMIT ?
                )
                UPDATE findings u SET ownership_subject_id = pick.first_sid FROM pick
                 WHERE u.id = pick.finding_id AND u.ownership_subject_id IS NULL
                """, params);
    }

    /** Populate step for AI findings once AI_GRID has left LEGACY; a no-op before. Returns how many were linked. */
    @Transactional
    public int linkAiBatch(int limit) {
        if (authority.stateFor(Domain.AI_GRID) == State.LEGACY) return 0;
        return linkAi("TRUE", limit);
    }

    /**
     * The unlinked AI findings among {@code findingIds} that are held back as CONFLICT (two or more targets with
     * different owners), so readers show them as CONFLICT rather than UNOWNED (§6.11 rule 4). Empty while AI_GRID is LEGACY.
     */
    @Transactional(readOnly = true)
    public java.util.Set<UUID> aiConflicts(List<UUID> findingIds) {
        if (findingIds.isEmpty() || authority.stateFor(Domain.AI_GRID) == State.LEGACY) return java.util.Set.of();
        return java.util.Set.copyOf(jdbc.queryForList(aiTargets("f.ownership_subject_id IS NULL AND f.finding_kind IN " + AI_KINDS
                + " AND f.id IN (SELECT ids.id FROM unnest(?::uuid[]) AS ids(id))") + "SELECT finding_id FROM per WHERE " + AI_CONFLICT,
                UUID.class, uuidArray(findingIds)));
    }

    /** Evidence for the AI link backlog: unlinked open or suppressed AI findings, and those held back as CONFLICT. */
    @Transactional(readOnly = true)
    public AiLinkBacklog aiLinkBacklog() {
        if (authority.stateFor(Domain.AI_GRID) == State.LEGACY) return new AiLinkBacklog(0, 0);
        Map<String, Object> row = jdbc.queryForMap(aiTargets("f.ownership_subject_id IS NULL AND f.status IN ('OPEN', 'SUPPRESSED')"
                + " AND f.finding_kind IN " + AI_KINDS) + "SELECT count(*) FILTER (WHERE NOT " + AI_CONFLICT + ") AS unlinked,"
                + " count(*) FILTER (WHERE " + AI_CONFLICT + ") AS conflicts FROM per");
        return new AiLinkBacklog(number(row, "unlinked"), number(row, "conflicts"));
    }

    /** Keyed by an unnest() join, which plans as primary-key lookups whatever the table statistics say. */
    private int linkTo(String target, String where, String ids) {
        return jdbc.update("UPDATE findings f SET ownership_subject_id = " + target + " FROM unnest(?::uuid[]) AS ids(id)"
                + " WHERE f.id = ids.id AND f.ownership_subject_id IS NULL AND " + where + " AND " + target + " IS NOT NULL", ids);
    }

    private static String uuidArray(List<UUID> ids) {
        return "{" + ids.stream().distinct().map(UUID::toString).collect(java.util.stream.Collectors.joining(",")) + "}";
    }

    /** Populate step (plan §15.2): links up to {@code limit} unlinked VULNERABILITY findings to their asset's subject (v1). */
    @Transactional
    public int linkBatch(int limit) {
        return jdbc.update("""
                UPDATE findings f SET ownership_subject_id = a.ownership_subject_id FROM assets a
                 WHERE f.id IN (SELECT f2.id FROM findings f2 JOIN assets a2 ON a2.id = f2.asset_id
                                 WHERE f2.ownership_subject_id IS NULL AND a2.ownership_subject_id IS NOT NULL
                                   AND f2.finding_kind = 'VULNERABILITY' ORDER BY f2.id LIMIT ?)
                   AND a.id = f.asset_id
                """, limit);
    }

    /**
     * §3.6 step 3 and step 5, once CLOUD_BOM is CANONICAL: moves up to {@code limit} VULNERABILITY findings to their
     * v2 target and gives CRYPTO findings their occurrence subject, keyed by finding ID and guarded by the current value,
     * so a rerun changes nothing. One event per batch. Also keeps findings current afterwards, e.g. when a component is
     * registered later or an occurrence retires (back to the asset, or to no subject for CRYPTO).
     */
    @Transactional
    public int switchBatch(int limit) {
        if (authority.stateFor(Domain.CLOUD_BOM) != State.CANONICAL) return 0;
        int vulnerabilities = moveTo(V2_TARGET, "f.finding_kind = 'VULNERABILITY' AND f.asset_id IS NOT NULL", false, limit);
        int crypto = moveTo(CRYPTO_TARGET, "f.finding_kind = 'CRYPTO'", true, limit);
        if (vulnerabilities + crypto > 0) {
            events.record("FINDING_SUBJECTS_SWITCHED", null, null, null, "finding-adapter-registry",
                    "vulnerabilityFindings", vulnerabilities, "cryptoFindings", crypto);
        }
        return vulnerabilities + crypto;
    }

    /**
     * Sets up to {@code limit} findings matching {@code where} to {@code target}, only where the value differs. A null
     * target is written only when {@code nullable} (CRYPTO without an occurrence is unowned, never another subject).
     */
    private int moveTo(String target, String where, boolean nullable, int limit) {
        return jdbc.update("UPDATE findings u SET ownership_subject_id = t.target FROM ("
                + " SELECT x.id, x.target FROM (SELECT f.id, f.ownership_subject_id AS current, " + target + " AS target"
                + "   FROM findings f WHERE " + where + ") x"
                + "  WHERE x.current IS DISTINCT FROM x.target" + (nullable ? "" : " AND x.target IS NOT NULL")
                + "  ORDER BY x.id LIMIT ?) t WHERE u.id = t.id", limit);
    }

    /** §3.6 step 1: what v2 and the CRYPTO adapter would do, without writing. */
    @Transactional(readOnly = true)
    public DarkReport darkReport() {
        Map<String, Object> v = jdbc.queryForMap("""
                SELECT count(*) AS total,
                       count(*) FILTER (WHERE f.component_id IS NULL) AS no_component,
                       count(*) FILTER (WHERE f.component_id IS NOT NULL AND ic.id IS NULL) AS component_missing,
                       count(*) FILTER (WHERE ic.id IS NOT NULL AND ic.asset_id IS DISTINCT FROM f.asset_id) AS asset_mismatch,
                       count(*) FILTER (WHERE ic.id IS NOT NULL AND ic.asset_id = f.asset_id AND ic.ownership_subject_id IS NULL) AS not_registered,
                       count(*) FILTER (WHERE ic.asset_id = f.asset_id AND s.lifecycle_status = 'RETIRED') AS subject_retired,
                       count(*) FILTER (WHERE ic.asset_id = f.asset_id AND s.lifecycle_status = 'ACTIVE'
                                          AND s.id IS DISTINCT FROM f.ownership_subject_id) AS would_move,
                       count(*) FILTER (WHERE ic.asset_id = f.asset_id AND s.lifecycle_status = 'ACTIVE'
                                          AND s.id IS DISTINCT FROM a.ownership_subject_id
                                          AND (eo.ownership_status, eo.owner_team_id) IS DISTINCT FROM (ea.ownership_status, ea.owner_team_id)) AS owner_changes
                  FROM findings f
                  LEFT JOIN assets a ON a.id = f.asset_id
                  LEFT JOIN inventory_components ic ON ic.id = f.component_id
                  LEFT JOIN ownership_subject s ON s.id = ic.ownership_subject_id
                  LEFT JOIN ownership_effective_assignment ea ON ea.subject_id = a.ownership_subject_id
                  LEFT JOIN ownership_effective_assignment eo ON eo.subject_id = s.id
                 WHERE f.finding_kind = 'VULNERABILITY' AND f.asset_id IS NOT NULL
                """);
        Map<String, Object> c = jdbc.queryForMap("SELECT count(*) AS total, count(" + CRYPTO_TARGET + ") AS with_subject FROM findings f WHERE f.finding_kind = 'CRYPTO'");
        Map<String, Long> stay = new LinkedHashMap<>();
        stay.put("NO_COMPONENT", number(v, "no_component"));
        stay.put("COMPONENT_MISSING", number(v, "component_missing"));
        stay.put("ASSET_MISMATCH", number(v, "asset_mismatch"));
        stay.put("NOT_REGISTERED", number(v, "not_registered"));
        stay.put("SUBJECT_RETIRED", number(v, "subject_retired"));
        long cryptoTotal = number(c, "total");
        long cryptoWith = number(c, "with_subject");
        return new DarkReport(authority.stateFor(Domain.CLOUD_BOM).name(), number(v, "total"), number(v, "would_move"), stay,
                number(v, "owner_changes"), cryptoTotal, cryptoWith, cryptoTotal - cryptoWith);
    }

    private static long number(Map<String, Object> row, String key) {
        Object value = row.get(key);
        return value == null ? 0L : ((Number) value).longValue();
    }
}
