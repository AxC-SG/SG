package com.prototype.vulnwatch.service.assetidentity;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Reads for the Phase 4 reader switches (asset dedup requirements §10.3, §14). Each consumer moves to canonical assets
 * on its own, per tenant, through {@code canonical_reader_setting}; with its switch off the consumer keeps its
 * per-source behaviour. This service never writes; {@link AssetLinkingService} owns the switch table.
 *
 * <p>Source findings are never merged or suppressed: they stay per component and asset (§4.2). Grouped reads put the
 * findings of one canonical asset and vulnerability in one row.
 */
@Service
public class CanonicalReadService {

    /** The consumers that can switch, in rollout order (§10.3). */
    public enum Reader { INVENTORY_HOSTS, ASSET_COUNTS, FINDINGS_GROUPING, SLA, OWNERSHIP, TICKETS, CAMPAIGNS }

    /** Claim priority of the winning source kind, lower wins (same order as {@code ownership_claim.priority}). */
    private static final Map<String, Integer> SOURCE_PRIORITY = Map.of(
            "MANUAL", 1, "SERVICENOW", 2, "CLOUD_STRUCTURED", 3, "AI_GRID", 4, "CLOUD_TAG", 5, "DIRECTORY", 6);

    public record CanonicalOwner(String status, UUID teamId, String teamName, String sourceKind, UUID fromAssetId,
                                 List<UUID> conflictingTeamIds) {
        static final CanonicalOwner UNOWNED = new CanonicalOwner("UNOWNED", null, null, null, null, List.of());
    }

    public record FindingGroup(UUID canonicalAssetId, String assetName, UUID vulnerabilityId, String externalId,
                               String severity, String status, int sourceFindingCount, int sourceAssetCount,
                               List<UUID> findingIds, List<String> displayIds, Double maxRiskScore, Instant firstSeenAt,
                               Instant dueAt, Instant latestDueAt, boolean slaBreached, List<String> tickets,
                               CanonicalOwner owner) {
    }

    public record FindingGroupPage(List<FindingGroup> items, int page, int size, long total, long sourceFindings,
                                   boolean slaCanonical, boolean ownershipCanonical) {
    }

    public record CampaignCounts(UUID campaignId, long sourceFindings, long openSourceFindings, long sourceAssets,
                                 long canonicalAssets, long openCanonicalGroups) {
    }

    /** An existing ticket on another finding of the same canonical asset and vulnerability. */
    public record SiblingTicket(UUID findingId, String incidentId, String incidentStatus, String incidentProvider) {
    }

    private final JdbcTemplate jdbc;

    public CanonicalReadService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // ── Switches ─────────────────────────────────────────────────────────────────────────────────

    /** Every reader and whether it reads canonical assets for the current tenant. */
    public Map<Reader, Boolean> readers() {
        Map<Reader, Boolean> out = new LinkedHashMap<>();
        for (Reader reader : Reader.values()) out.put(reader, false);
        jdbc.query("SELECT reader, enabled FROM canonical_reader_setting", rs -> {
            try {
                out.put(Reader.valueOf(rs.getString(1)), rs.getBoolean(2));
            } catch (IllegalArgumentException unknown) {
                // A reader this binary does not know stays off.
            }
        });
        return out;
    }

    public boolean isEnabled(Reader reader) {
        List<Boolean> rows = jdbc.queryForList("SELECT enabled FROM canonical_reader_setting WHERE reader = ?", Boolean.class,
                reader.name());
        return !rows.isEmpty() && Boolean.TRUE.equals(rows.get(0));
    }

    // ── ASSET_COUNTS ─────────────────────────────────────────────────────────────────────────────

    /**
     * Distinct canonical assets with an applicable, active component per vulnerability (the canonical form of
     * {@code org_cve_records.matched_asset_count}). A source asset not yet linked counts as itself.
     */
    public Map<UUID, Long> canonicalMatchedAssetCounts(Collection<UUID> vulnerabilityIds) {
        Map<UUID, Long> out = new HashMap<>();
        if (vulnerabilityIds == null || vulnerabilityIds.isEmpty()) return out;
        jdbc.query("""
                SELECT s.vulnerability_id, count(DISTINCT coalesce(m.canonical_asset_id, c.asset_id))
                  FROM component_vulnerability_states s
                  JOIN inventory_components c ON c.id = s.component_id
                  LEFT JOIN canonical_asset_member m ON m.asset_id = c.asset_id
                 WHERE s.vulnerability_id = ANY (?)
                   AND c.component_status = 'ACTIVE'
                   AND s.applicability_state = 'APPLICABLE'
                 GROUP BY s.vulnerability_id
                """, rs -> { out.put(rs.getObject(1, UUID.class), rs.getLong(2)); },
                (Object) vulnerabilityIds.toArray(UUID[]::new));
        return out;
    }

    // ── OWNERSHIP (decision D-3) ─────────────────────────────────────────────────────────────────

    /**
     * The owner of a canonical asset: among its members' effective owners, the one won by the highest-priority source
     * (manual, ServiceNow, cloud account, AI Grid, cloud tag, directory). Two members owned by different teams at the
     * same priority make a CONFLICT, which names both teams. Members' own assignments are not changed.
     */
    public CanonicalOwner canonicalOwner(UUID canonicalAssetId) {
        Map<UUID, CanonicalOwner> owners = canonicalOwners(List.of(canonicalAssetId));
        return owners.getOrDefault(canonicalAssetId, CanonicalOwner.UNOWNED);
    }

    public Map<UUID, CanonicalOwner> canonicalOwners(Collection<UUID> canonicalAssetIds) {
        Map<UUID, List<Object[]>> candidates = new HashMap<>();
        if (canonicalAssetIds == null || canonicalAssetIds.isEmpty()) return Map.of();
        jdbc.query("""
                SELECT m.canonical_asset_id, a.id, e.ownership_status, e.owner_team_id, e.ownership_source_kind, t.name,
                       a.created_at
                  FROM canonical_asset_member m
                  JOIN assets a ON a.id = m.asset_id
                  CROSS JOIN LATERAL ownership_effective_for(a.ownership_subject_id) e
                  LEFT JOIN team t ON t.id = e.owner_team_id
                 WHERE m.canonical_asset_id = ANY (?) AND a.ownership_subject_id IS NOT NULL
                 ORDER BY a.created_at, a.id
                """, rs -> {
            candidates.computeIfAbsent(rs.getObject(1, UUID.class), k -> new ArrayList<>()).add(new Object[] {
                    rs.getObject(2, UUID.class), rs.getString(3), rs.getObject(4, UUID.class), rs.getString(5), rs.getString(6)});
        }, (Object) canonicalAssetIds.toArray(UUID[]::new));
        Map<UUID, CanonicalOwner> out = new HashMap<>();
        candidates.forEach((canonical, rows) -> out.put(canonical, chooseOwner(rows)));
        return out;
    }

    /** Rows: assetId, status, teamId, sourceKind, teamName, oldest member first. */
    static CanonicalOwner chooseOwner(List<Object[]> rows) {
        Object[] best = null;
        int bestPriority = Integer.MAX_VALUE;
        for (Object[] row : rows) {
            if (!"OWNED".equals(row[1]) || row[2] == null) continue;
            int priority = SOURCE_PRIORITY.getOrDefault(row[3] == null ? "" : ((String) row[3]).toUpperCase(Locale.ROOT), 99);
            if (priority < bestPriority) {
                best = row;
                bestPriority = priority;
            }
        }
        if (best == null) return CanonicalOwner.UNOWNED;
        List<UUID> conflicting = new ArrayList<>();
        for (Object[] row : rows) {
            if (!"OWNED".equals(row[1]) || row[2] == null || row[2].equals(best[2])) continue;
            int priority = SOURCE_PRIORITY.getOrDefault(row[3] == null ? "" : ((String) row[3]).toUpperCase(Locale.ROOT), 99);
            if (priority == bestPriority && !conflicting.contains((UUID) row[2])) conflicting.add((UUID) row[2]);
        }
        if (!conflicting.isEmpty()) {
            List<UUID> teams = new ArrayList<>();
            teams.add((UUID) best[2]);
            teams.addAll(conflicting);
            return new CanonicalOwner("CONFLICT", null, null, (String) best[3], null, teams);
        }
        return new CanonicalOwner("OWNED", (UUID) best[2], (String) best[4], (String) best[3], (UUID) best[0], List.of());
    }

    // ── FINDINGS_GROUPING + SLA (decisions D-1, D-2) ─────────────────────────────────────────────

    /**
     * Vulnerability findings grouped by canonical asset and vulnerability: one row per real machine and problem, with
     * the count of source findings. With the SLA reader on, the group has one clock: the earliest first-seen and the
     * earliest due date of its findings (D-2, most conservative); otherwise the per-source due dates are only reported
     * as a range.
     */
    public FindingGroupPage findingGroups(String status, String severity, UUID canonicalAssetId, int page, int size) {
        int pageSize = Math.max(1, Math.min(size, 200));
        int pageNumber = Math.max(0, page);
        String statusValue = status == null || status.isBlank() ? "OPEN" : status.trim().toUpperCase(Locale.ROOT);
        String severityValue = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        boolean sla = isEnabled(Reader.SLA);
        boolean ownership = isEnabled(Reader.OWNERSHIP);
        String grouped = """
                WITH f AS (
                    SELECT f.id, f.display_id, f.status, f.asset_id, f.vulnerability_id, f.risk_score, f.due_at,
                           coalesce(f.first_observed_at, f.created_at) AS first_seen,
                           f.incident_id, f.incident_provider,
                           upper(coalesce(f.severity_override, v.severity)) AS severity,
                           v.external_id,
                           coalesce(m.canonical_asset_id, f.asset_id) AS group_id,
                           m.canonical_asset_id
                      FROM findings f
                      JOIN vulnerabilities v ON v.id = f.vulnerability_id
                      LEFT JOIN canonical_asset_member m ON m.asset_id = f.asset_id
                     WHERE f.finding_kind = 'VULNERABILITY' AND f.asset_id IS NOT NULL AND f.status = ?
                       AND (?::text IS NULL OR upper(coalesce(f.severity_override, v.severity)) = ?)
                       AND (?::uuid IS NULL OR m.canonical_asset_id = ?)
                ), g AS (
                    SELECT group_id, max(canonical_asset_id::text)::uuid AS canonical_asset_id, vulnerability_id,
                           max(external_id) AS external_id,
                           (array_agg(severity ORDER BY CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
                               WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END))[1] AS severity,
                           count(*) AS findings, count(DISTINCT asset_id) AS assets,
                           array_agg(id ORDER BY first_seen, id) AS finding_ids,
                           array_agg(display_id ORDER BY first_seen, id) AS display_ids,
                           max(risk_score) AS max_risk, min(first_seen) AS first_seen,
                           min(due_at) AS due_at, max(due_at) AS latest_due,
                           coalesce(array_agg(DISTINCT incident_provider || ':' || incident_id)
                               FILTER (WHERE incident_id IS NOT NULL), '{}') AS tickets
                      FROM f GROUP BY group_id, vulnerability_id
                )
                """;
        Object[] args = {statusValue, severityValue, severityValue, canonicalAssetId, canonicalAssetId};
        Map<String, Object> totals = jdbc.queryForMap(grouped + "SELECT count(*) AS groups, coalesce(sum(findings), 0) AS findings FROM g", args);
        List<Object> pageArgs = new ArrayList<>(java.util.Arrays.asList(args));
        pageArgs.add(pageSize);
        pageArgs.add((long) pageNumber * pageSize);
        List<FindingGroup> rows = jdbc.query(grouped + """
                SELECT g.*, coalesce(c.display_name, a.name) AS asset_name
                  FROM g
                  LEFT JOIN canonical_asset c ON c.id = g.canonical_asset_id
                  LEFT JOIN assets a ON a.id = g.group_id
                 ORDER BY g.max_risk DESC NULLS LAST, g.first_seen, g.group_id, g.vulnerability_id
                 LIMIT ? OFFSET ?
                """, (rs, i) -> group(rs, sla, statusValue), pageArgs.toArray());
        if (ownership) {
            Map<UUID, CanonicalOwner> owners = canonicalOwners(rows.stream().map(FindingGroup::canonicalAssetId)
                    .filter(java.util.Objects::nonNull).distinct().toList());
            List<FindingGroup> withOwners = new ArrayList<>(rows.size());
            for (FindingGroup row : rows) {
                CanonicalOwner owner = row.canonicalAssetId() == null ? null
                        : owners.getOrDefault(row.canonicalAssetId(), CanonicalOwner.UNOWNED);
                withOwners.add(new FindingGroup(row.canonicalAssetId(), row.assetName(), row.vulnerabilityId(),
                        row.externalId(), row.severity(), row.status(), row.sourceFindingCount(), row.sourceAssetCount(),
                        row.findingIds(), row.displayIds(), row.maxRiskScore(), row.firstSeenAt(), row.dueAt(), row.latestDueAt(),
                        row.slaBreached(), row.tickets(), owner));
            }
            rows = withOwners;
        }
        return new FindingGroupPage(rows, pageNumber, pageSize, ((Number) totals.get("groups")).longValue(),
                ((Number) totals.get("findings")).longValue(), sla, ownership);
    }

    private FindingGroup group(ResultSet rs, boolean sla, String status) throws SQLException {
        Instant due = instant(rs, "due_at");
        Instant latestDue = instant(rs, "latest_due");
        Instant now = Instant.now();
        // With one SLA clock the earliest due date decides; per source, the group is breached only when every
        // finding is (the per-source view counts each breach separately).
        boolean breached = sla ? due != null && due.isBefore(now) : latestDue != null && latestDue.isBefore(now);
        double risk = rs.getDouble("max_risk");
        Double maxRisk = rs.wasNull() ? null : risk;
        return new FindingGroup(
                rs.getObject("canonical_asset_id", UUID.class),
                rs.getString("asset_name"),
                rs.getObject("vulnerability_id", UUID.class),
                rs.getString("external_id"),
                rs.getString("severity"),
                status,
                rs.getInt("findings"),
                rs.getInt("assets"),
                uuids(rs.getArray("finding_ids")),
                strings(rs.getArray("display_ids")),
                maxRisk,
                instant(rs, "first_seen"),
                sla ? due : null,
                latestDue,
                breached,
                strings(rs.getArray("tickets")),
                null);
    }

    // ── TICKETS ─────────────────────────────────────────────────────────────────────────────────

    /**
     * With the TICKETS reader on, the first open ticket on another finding of the same canonical asset and
     * vulnerability, so one real problem gets one ticket.
     */
    public Optional<SiblingTicket> siblingTicket(UUID findingId) {
        if (!isEnabled(Reader.TICKETS)) return Optional.empty();
        List<SiblingTicket> rows = jdbc.query("""
                SELECT other.id, other.incident_id, other.incident_status, other.incident_provider
                  FROM findings f
                  JOIN canonical_asset_member mf ON mf.asset_id = f.asset_id
                  JOIN canonical_asset_member mo ON mo.canonical_asset_id = mf.canonical_asset_id
                  JOIN findings other ON other.asset_id = mo.asset_id AND other.vulnerability_id = f.vulnerability_id
                 WHERE f.id = ? AND other.id <> f.id AND other.incident_id IS NOT NULL AND other.incident_id <> ''
                   AND other.status IN ('OPEN', 'SUPPRESSED')
                 ORDER BY other.created_at, other.id
                 LIMIT 1
                """, (rs, i) -> new SiblingTicket(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4)),
                findingId);
        return rows.stream().findFirst();
    }

    // ── CAMPAIGNS ───────────────────────────────────────────────────────────────────────────────

    /** A campaign's members counted per source and per canonical asset. */
    public CampaignCounts campaignCounts(UUID campaignId) {
        Map<String, Object> row = jdbc.queryForMap("""
                SELECT count(*) AS findings,
                       count(*) FILTER (WHERE f.status = 'OPEN') AS open_findings,
                       count(DISTINCT f.asset_id) AS assets,
                       count(DISTINCT coalesce(m.canonical_asset_id, f.asset_id)) AS canonical_assets,
                       count(DISTINCT (coalesce(m.canonical_asset_id, f.asset_id), f.vulnerability_id))
                           FILTER (WHERE f.status = 'OPEN') AS open_groups
                  FROM campaign_findings cf
                  JOIN findings f ON f.id = cf.finding_id
                  LEFT JOIN canonical_asset_member m ON m.asset_id = f.asset_id
                 WHERE cf.campaign_id = ?
                """, campaignId);
        return new CampaignCounts(campaignId, num(row, "findings"), num(row, "open_findings"), num(row, "assets"),
                num(row, "canonical_assets"), num(row, "open_groups"));
    }

    // ── helpers ─────────────────────────────────────────────────────────────────────────────────

    private static long num(Map<String, Object> row, String key) {
        Object value = row.get(key);
        return value == null ? 0 : ((Number) value).longValue();
    }

    private static List<UUID> uuids(Array array) throws SQLException {
        if (array == null) return List.of();
        Object[] values = (Object[]) array.getArray();
        List<UUID> out = new ArrayList<>(values.length);
        for (Object value : values) if (value != null) out.add(value instanceof UUID u ? u : UUID.fromString(value.toString()));
        return out;
    }

    private static List<String> strings(Array array) throws SQLException {
        if (array == null) return List.of();
        Object[] values = (Object[]) array.getArray();
        List<String> out = new ArrayList<>(values.length);
        for (Object value : values) if (value != null) out.add(value.toString());
        return out;
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        java.sql.Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }

    static Set<String> readerNames() {
        Set<String> out = new java.util.TreeSet<>();
        for (Reader reader : Reader.values()) out.add(reader.name());
        return out;
    }
}
