package com.prototype.vulnwatch.service.ownership;

import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.Domain;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.State;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Domain-aware ownership read envelope (plan §7.5, design §8). A row is CANONICAL only when its domain's authority is
 * CANONICAL <em>and</em> the consumer's read wave is enabled for the tenant; otherwise it is
 * LEGACY_PENDING_MIGRATION with the legacy free-text label, never UNOWNED. DARK is never shown to normal readers.
 * Owner names are joined from {@code team} at read time and never stored on assets or findings.
 */
@Component
public class OwnershipReadAdapter {

    public enum Consumer { INVENTORY, FINDINGS, CAMPAIGNS, TICKETS, AI }

    public record Summary(UUID objectId, String authorityDomain, String authorityState, UUID subjectId, UUID ownerTeamId,
                          String ownerTeamName, String ownershipStatus, UUID originSubjectId, UUID assignmentId, String sourceKind,
                          Instant resolvedAt, Boolean stale, Integer inheritanceDepth, String legacyOwnerLabel) { }

    /**
     * {@code refreshing} counts linked rows whose cached result is missing or awaiting refresh; it is always 0 when the
     * cache is off, because the live walk has no propagation delay.
     */
    public record Coverage(String authorityState, long owned, long unowned, long conflict, long unlinked, long refreshing) { }

    public static final int MAX_IDS = 200;

    private final JdbcTemplate jdbc;
    private final OwnershipAuthorityService authority;
    private final OwnershipEffectiveCacheService cache;
    private final FindingSubjectAdapterRegistry findingSubjects;
    private final Map<Consumer, Set<String>> readWaves;

    /**
     * Read waves per consumer: a comma-separated tenant ID list or {@code *}, empty (off) by default. Campaigns and
     * tickets (Phase 0B §4.10 step 4) are enabled per tenant only after CORE is CANONICAL; emptying a wave is the
     * rollback. The AI wave ({@code app.ownership.read-waves.ai}, Release 3 F1) gates every AI Grid reader on the
     * AI_GRID domain; it is off by default.
     */
    public OwnershipReadAdapter(JdbcTemplate jdbc, OwnershipAuthorityService authority, OwnershipEffectiveCacheService cache,
                                FindingSubjectAdapterRegistry findingSubjects,
                                @Value("${app.ownership.read-waves.inventory:}") String inventory,
                                @Value("${app.ownership.read-waves.findings:}") String findings,
                                @Value("${app.ownership.read-waves.campaigns:}") String campaigns,
                                @Value("${app.ownership.read-waves.tickets:}") String tickets,
                                @Value("${app.ownership.read-waves.ai:}") String ai) {
        this.jdbc = jdbc;
        this.authority = authority;
        this.cache = cache;
        this.findingSubjects = findingSubjects;
        this.readWaves = Map.of(Consumer.INVENTORY, parse(inventory), Consumer.FINDINGS, parse(findings),
                Consumer.CAMPAIGNS, parse(campaigns), Consumer.TICKETS, parse(tickets), Consumer.AI, parse(ai));
    }

    /** True when {@code consumer} reads canonical ownership for the current tenant. */
    public boolean canonical(Consumer consumer, Domain domain) {
        Set<String> wave = readWaves.getOrDefault(consumer, Set.of());
        UUID tenant = TenantContext.getCurrentTenantId();
        boolean enabled = wave.contains("*") || (tenant != null && wave.contains(tenant.toString()));
        return enabled && authority.stateFor(domain) == State.CANONICAL;
    }

    /** True when the AI consumers read canonical ownership for the current tenant: the AI wave and AI_GRID authority. */
    public boolean aiCanonical() {
        return canonical(Consumer.AI, Domain.AI_GRID);
    }

    /** True when any domain is canonical for {@code consumer}; false without a DB call while the wave is off. */
    public boolean anyCanonical(Consumer consumer) {
        for (Domain domain : Domain.values()) {
            if (canonical(consumer, domain)) return true;
        }
        return false;
    }

    /** Domain-aware asset envelope: each row is canonical only when its own asset type's domain is canonical. */
    @Transactional(readOnly = true)
    public List<Summary> forAssets(List<UUID> assetIds) {
        List<UUID> ids = bounded(assetIds);
        if (ids.isEmpty()) return List.of();
        Map<Domain, Boolean> canonicalByDomain = canonicalByDomain(Consumer.INVENTORY);
        List<Summary> rows = jdbc.query("""
                SELECT a.id, a.type, a.ownership_subject_id, e.owner_team_id, t.name, e.ownership_status, e.ownership_origin_subject_id,
                       e.ownership_assignment_id, e.ownership_source_kind, e.ownership_resolved_at, e.ownership_stale, e.inheritance_depth,
                       COALESCE(a.owner_team, a.support_group)
                  FROM assets a
                  LEFT JOIN ownership_effective_assignment e ON e.subject_id = a.ownership_subject_id
                  LEFT JOIN team t ON t.id = e.owner_team_id
                 WHERE a.id = ANY (?::uuid[])
                """, (rs, row) -> assetSummary(rs, canonicalByDomain), array(ids));
        return order(ids, rows);
    }

    /**
     * Every asset's envelope in one statement, for the unpaginated asset list. Empty while no domain is canonical for
     * inventory (callers render legacy values). With the effective cache on it joins the cache, so a row may lag a
     * change by the propagation delay, and a linked asset whose cache row does not exist yet has a null status
     * (still refreshing) rather than UNOWNED; staleness is not cached and is null. Without the cache it walks live.
     */
    @Transactional(readOnly = true)
    public Map<UUID, Summary> forAllAssets() {
        Map<Domain, Boolean> canonicalByDomain = canonicalByDomain(Consumer.INVENTORY);
        if (!canonicalByDomain.containsValue(true)) return Map.of();
        String sql = cache.enabled() ? """
                SELECT a.id, a.type, a.ownership_subject_id, c.owner_team_id, t.name, c.ownership_status, c.origin_subject_id,
                       c.assignment_id, oa.winning_source_kind, oa.resolved_at, NULL::boolean, c.inheritance_depth,
                       COALESCE(a.owner_team, a.support_group)
                  FROM assets a
                  LEFT JOIN ownership_effective_cache c ON c.subject_id = a.ownership_subject_id AND c.role = 'TECHNICAL_OWNER'
                  LEFT JOIN ownership_assignment oa ON oa.id = c.assignment_id
                  LEFT JOIN team t ON t.id = c.owner_team_id
                """ : """
                SELECT a.id, a.type, a.ownership_subject_id, e.owner_team_id, t.name, e.ownership_status, e.ownership_origin_subject_id,
                       e.ownership_assignment_id, e.ownership_source_kind, e.ownership_resolved_at, e.ownership_stale, e.inheritance_depth,
                       COALESCE(a.owner_team, a.support_group)
                  FROM assets a
                  LEFT JOIN ownership_effective_assignment e ON e.subject_id = a.ownership_subject_id
                  LEFT JOIN team t ON t.id = e.owner_team_id
                """;
        Map<UUID, Summary> byId = new LinkedHashMap<>();
        jdbc.query(sql, rs -> {
            Summary summary = assetSummary(rs, canonicalByDomain);
            byId.put(summary.objectId(), summary);
        });
        return byId;
    }

    /** An AI artifact's envelope plus its legacy owner label, which the wave telemetry compares against the canonical team. */
    public record AiArtifactOwnership(Summary summary, String legacyOwnerLabel) { }

    /**
     * Owner envelopes of AI artifacts (Release 3 F1). Canonical only when the AI wave and AI_GRID authority are both
     * on; otherwise every row is LEGACY_PENDING_MIGRATION with the legacy {@code owner_name} and no ownership query
     * runs. Owner names are joined from {@code team} at read time.
     */
    @Transactional(readOnly = true)
    public Map<UUID, AiArtifactOwnership> forAiArtifacts(List<UUID> artifactIds) {
        List<UUID> ids = bounded(artifactIds);
        if (ids.isEmpty()) return Map.of();
        boolean canonical = aiCanonical();
        Map<UUID, AiArtifactOwnership> byId = new LinkedHashMap<>();
        if (!canonical) {
            jdbc.query("SELECT id, owner_name FROM ai_security_artifacts WHERE id = ANY (?::uuid[])", rs -> {
                UUID id = rs.getObject(1, UUID.class);
                String label = rs.getString(2);
                byId.put(id, new AiArtifactOwnership(legacy(id, Domain.AI_GRID.name(), label), label));
            }, array(ids));
            return byId;
        }
        jdbc.query("""
                SELECT a.id, NULL, a.ownership_subject_id, e.owner_team_id, t.name, e.ownership_status, e.ownership_origin_subject_id,
                       e.ownership_assignment_id, e.ownership_source_kind, e.ownership_resolved_at, e.ownership_stale, e.inheritance_depth,
                       a.owner_name
                  FROM ai_security_artifacts a
                  LEFT JOIN ownership_effective_assignment e ON e.subject_id = a.ownership_subject_id
                  LEFT JOIN team t ON t.id = e.owner_team_id
                 WHERE a.id = ANY (?::uuid[])
                """, rs -> {
            Summary summary = summary(rs, true, Domain.AI_GRID.name());
            byId.put(summary.objectId(), new AiArtifactOwnership(summary, rs.getString(13)));
        }, array(ids));
        return byId;
    }

    /**
     * Predicate over {@code ai_security_artifacts} aliased {@code alias} for the AI inventory owner filters. Binds
     * {@code :ownershipTeamId} and {@code :ownershipStatus} (named parameters, either may be null); an unlinked artifact
     * is UNOWNED. Null when neither is set. 409 while the AI read wave is not canonical (legacy labels cannot be
     * filtered by canonical team), 400 for an unknown status.
     */
    public String aiFilterPredicate(String alias, UUID teamId, String status) {
        if (teamId == null && (status == null || status.isBlank())) return null;
        if (!aiCanonical()) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.CONFLICT,
                    "Owner team and ownership status filters are available once AI ownership is canonical");
        }
        if (status != null && !status.isBlank() && !Set.of("OWNED", "UNOWNED", "CONFLICT").contains(status)) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Unknown ownership status");
        }
        if (cache.enabled()) return aiCachedFilterPredicate(alias, teamId, status);
        return "(CAST(:ownershipTeamId AS uuid) IS NULL OR (SELECT e.owner_team_id FROM ownership_effective_assignment e WHERE e.subject_id = "
                + alias + ".ownership_subject_id) = :ownershipTeamId)"
                + " AND (CAST(:ownershipStatus AS text) IS NULL OR COALESCE((SELECT e.ownership_status FROM ownership_effective_assignment e"
                + " WHERE e.subject_id = " + alias + ".ownership_subject_id), 'UNOWNED') = :ownershipStatus)";
    }

    /**
     * The AI owner filter on the effective cache, shaped by the filters actually set (Release 3 F7: the per-row live walk
     * took 3 s at 250,000 artifacts). A team drives from the cache's team index, which carries the subject ID; a status
     * alone reads each row's cache entry by key. As with the other cached filters, a linked artifact whose cache entry
     * does not exist yet matches no team or status, and an unlinked one is UNOWNED.
     */
    private static String aiCachedFilterPredicate(String alias, UUID teamId, String status) {
        boolean statusSet = status != null && !status.isBlank();
        if (teamId != null) {
            return alias + ".ownership_subject_id IN (SELECT c.subject_id FROM ownership_effective_cache c"
                    + " WHERE c.role = 'TECHNICAL_OWNER' AND c.owner_team_id = :ownershipTeamId"
                    + (statusSet ? " AND c.ownership_status = :ownershipStatus" : "") + ")";
        }
        // A scalar subquery is not flattened, so each row probes the cache's primary key instead of a hash join over it.
        String cached = "(SELECT c.ownership_status FROM ownership_effective_cache c WHERE c.subject_id = " + alias
                + ".ownership_subject_id AND c.role = 'TECHNICAL_OWNER') = :ownershipStatus";
        return "UNOWNED".equals(status) ? "(" + alias + ".ownership_subject_id IS NULL OR " + cached + ")" : cached;
    }

    /** Which component rows an occurrence read covers (Phase 0B §3.7). */
    public enum OccurrenceTable { INVENTORY_COMPONENTS("inventory_components"), CBOM_COMPONENTS("cbom_components");
        private final String table;
        OccurrenceTable(String table) { this.table = table; }
    }

    /**
     * Owner envelopes for BOM or CBOM component rows, through their occurrence link (Phase 0B §3.7). Empty, with no
     * ownership query, unless inventory reads are canonical for CLOUD_BOM; callers then show no owner column value.
     */
    @Transactional(readOnly = true)
    public Map<UUID, Summary> forOccurrences(OccurrenceTable table, List<UUID> rowIds) {
        if (rowIds.isEmpty() || !canonical(Consumer.INVENTORY, Domain.CLOUD_BOM)) return Map.of();
        Map<UUID, Summary> byId = new LinkedHashMap<>();
        for (int from = 0; from < rowIds.size(); from += MAX_IDS) {
            List<UUID> batch = rowIds.subList(from, Math.min(rowIds.size(), from + MAX_IDS));
            jdbc.query("SELECT r.id, NULL, r.ownership_subject_id, e.owner_team_id, t.name, e.ownership_status, e.ownership_origin_subject_id,"
                    + " e.ownership_assignment_id, e.ownership_source_kind, e.ownership_resolved_at, e.ownership_stale, e.inheritance_depth, NULL"
                    + " FROM " + table.table + " r"
                    + " LEFT JOIN ownership_effective_assignment e ON e.subject_id = r.ownership_subject_id"
                    + " LEFT JOIN team t ON t.id = e.owner_team_id WHERE r.id = ANY (?::uuid[])",
                    rs -> { Summary summary = summary(rs, true, Domain.CLOUD_BOM.name()); byId.put(summary.objectId(), summary); },
                    array(batch));
        }
        return byId;
    }

    /** Largest owner-filtered id set a list query will accept; a broader filter must be narrowed. */
    public static final int MAX_OCCURRENCE_FILTER_IDS = 10_000;

    /**
     * SQL predicate for the BOM and CBOM owner filters (Phase 0B §3.7) over occurrence rows aliased {@code alias}:
     * a row matches on its live effective owner team and/or status, and an unlinked row is UNOWNED. Throws 409 while
     * CLOUD_BOM reads are not canonical, because legacy labels cannot be filtered by canonical team, and 400 for an
     * unknown status. Binds its parameters into {@code args}; returns null when neither filter is set.
     */
    public String occurrenceFilterPredicate(String alias, UUID teamId, String status, List<Object> args) {
        if (teamId == null && (status == null || status.isBlank())) return null;
        if (!canonical(Consumer.INVENTORY, Domain.CLOUD_BOM)) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.CONFLICT,
                    "Owner team and ownership status filters are available once BOM ownership is canonical");
        }
        if (status != null && !status.isBlank() && !Set.of("OWNED", "UNOWNED", "CONFLICT").contains(status)) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Unknown ownership status");
        }
        StringBuilder sql = new StringBuilder("(1 = 1");
        if (teamId != null) {
            sql.append(" AND (SELECT e.owner_team_id FROM ownership_effective_assignment e WHERE e.subject_id = ")
                    .append(alias).append(".ownership_subject_id) = ?");
            args.add(teamId);
        }
        if (status != null && !status.isBlank()) {
            sql.append(" AND COALESCE((SELECT e.ownership_status FROM ownership_effective_assignment e WHERE e.subject_id = ")
                    .append(alias).append(".ownership_subject_id), 'UNOWNED') = ?");
            args.add(status);
        }
        return sql.append(")").toString();
    }

    /**
     * IDs of the occurrence rows whose live owner matches, for list queries that cannot join the effective view (the
     * JPA-backed BOM component list). At most {@link #MAX_OCCURRENCE_FILTER_IDS}; more is a 400 asking for a narrower filter.
     */
    @Transactional(readOnly = true)
    public List<UUID> occurrenceIds(OccurrenceTable table, UUID teamId, String status) {
        List<Object> args = new java.util.ArrayList<>();
        String predicate = occurrenceFilterPredicate("r", teamId, status, args);
        if (predicate == null) return List.of();
        args.add(MAX_OCCURRENCE_FILTER_IDS + 1);
        List<UUID> ids = jdbc.queryForList("SELECT r.id FROM " + table.table + " r WHERE " + predicate + " ORDER BY r.id LIMIT ?",
                UUID.class, args.toArray());
        if (ids.size() > MAX_OCCURRENCE_FILTER_IDS) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST,
                    "More than " + MAX_OCCURRENCE_FILTER_IDS + " rows match this owner filter; add another filter");
        }
        return ids;
    }

    /**
     * One aggregate row of a CVE's affected-owner coverage. {@code outcome} is null on the bucket's totals row and a
     * {@link com.prototype.vulnwatch.service.CampaignOutcomeClassifier} outcome name on its per-outcome rows (where
     * {@code findings} is the outcome's count). {@code label} is the legacy owner label on PENDING_MIGRATION rows only.
     */
    public record CveCoverageRow(String bucket, UUID teamId, String label, String outcome, int assets, int occurrences,
                                 int openFindings, int findings, int stale) { }

    private static final String COVERAGE_OUTCOME = com.prototype.vulnwatch.service.CampaignOutcomeClassifier
            .sql("status", "closed_reason", "exception_type", "false", "false");

    private static final String COVERAGE_FINDINGS = """
            WITH fx AS (
                SELECT f.status, f.closed_reason, f.exception_type, f.owner_group, f.asset_id, f.component_id, f.ownership_subject_id AS sid
                  FROM findings f
                  JOIN vulnerabilities v ON v.id = f.vulnerability_id
                 WHERE v.external_id = ? AND f.finding_kind = 'VULNERABILITY'
            )""";

    private static final String COVERAGE_EFFECTIVE_LIVE = """
            , eff AS (
                SELECT s.sid, e.ownership_status, e.owner_team_id, COALESCE(e.ownership_stale, false) AS stale, false AS refreshing
                  FROM (SELECT DISTINCT sid FROM fx WHERE sid IS NOT NULL) s
                 CROSS JOIN LATERAL ownership_effective_for(s.sid) e
            )""";

    /**
     * A linked subject with no cache row, or an invalidated one, is awaiting refresh: it is neither owned nor unowned
     * yet (the convention of {@link #filter}, {@link #forAllAssets} and {@link #coverage}), so it is reported as
     * REFRESHING and counted as stale. Staleness of an owner claim is not cached, so only refresh state is reported.
     */
    private static final String COVERAGE_EFFECTIVE_CACHED = """
            , eff AS (
                SELECT s.sid, c.ownership_status, c.owner_team_id, false AS stale,
                       (c.subject_id IS NULL OR c.invalidated_at IS NOT NULL) AS refreshing
                  FROM (SELECT DISTINCT sid FROM fx WHERE sid IS NOT NULL) s
                  LEFT JOIN ownership_effective_cache c ON c.subject_id = s.sid AND c.role = 'TECHNICAL_OWNER'
            )""";

    private static final String COVERAGE_CANONICAL_TAIL = """
            , classified AS (
                SELECT CASE WHEN eff.refreshing THEN 'REFRESHING'
                            WHEN eff.ownership_status = 'OWNED' AND eff.owner_team_id IS NOT NULL THEN 'TEAM'
                            WHEN eff.ownership_status = 'CONFLICT' THEN 'CONFLICT'
                            ELSE 'UNOWNED' END AS bucket,
                       CASE WHEN NOT COALESCE(eff.refreshing, false) AND eff.ownership_status = 'OWNED' THEN eff.owner_team_id END AS team_id,
                       NULL::text AS label, COALESCE(eff.stale, false) OR COALESCE(eff.refreshing, false) AS stale,
                       fx.status, fx.asset_id, fx.component_id, %s AS outcome
                  FROM fx LEFT JOIN eff ON eff.sid = fx.sid
            )""".formatted(COVERAGE_OUTCOME);

    private static final String COVERAGE_LEGACY_TAIL = """
            , classified AS (
                SELECT 'PENDING_MIGRATION'::text AS bucket, NULL::uuid AS team_id, fx.owner_group AS label, false AS stale,
                       fx.status, fx.asset_id, fx.component_id, %s AS outcome
                  FROM fx
            )""".formatted(COVERAGE_OUTCOME);

    private static final String COVERAGE_AGGREGATE = """

            SELECT bucket, team_id, label, outcome, GROUPING(outcome) AS outcome_grouped, count(DISTINCT asset_id) AS assets,
                   count(DISTINCT component_id) AS occurrences, count(*) FILTER (WHERE status = 'OPEN') AS open_findings,
                   count(*) AS findings, count(*) FILTER (WHERE stale) AS stale
              FROM classified
             GROUP BY GROUPING SETS ((bucket, team_id, label), (bucket, team_id, label, outcome))
            """;

    /** The coverage statement for the given mode (exposed so the SLO test can record its plan). */
    public static String coverageSql(boolean canonical, boolean cached) {
        if (!canonical) return COVERAGE_FINDINGS + COVERAGE_LEGACY_TAIL + COVERAGE_AGGREGATE;
        return COVERAGE_FINDINGS + (cached ? COVERAGE_EFFECTIVE_CACHED : COVERAGE_EFFECTIVE_LIVE) + COVERAGE_CANONICAL_TAIL + COVERAGE_AGGREGATE;
    }

    /** The envelope of {@link #cveCoverage}: whether the read was canonical, and the aggregate rows. */
    public record CveCoverage(boolean canonical, List<CveCoverageRow> rows) { }

    /**
     * Affected-owner coverage rows for a CVE's VULNERABILITY findings, in one statement. The consumer's read wave and
     * CORE authority are checked here ({@link #canonical}); when not canonical every row is PENDING_MIGRATION under its
     * legacy label and no ownership query runs. When canonical it reads the effective owner once per distinct subject:
     * from {@code ownership_effective_cache} when the cache is enabled, else from the live walk. With the cache, a
     * linked subject with no cache row or an invalidated one is returned as bucket REFRESHING (all its rows have
     * {@code stale} set) so the caller keeps it out of the owner buckets and counts it as stale; on the live walk
     * {@code stale} is the owner claim's staleness. Read-only; a finding with no subject is UNOWNED and is never linked.
     */
    @Transactional(readOnly = true)
    public CveCoverage cveCoverage(Consumer consumer, String cveId) {
        boolean canonical = canonical(consumer, Domain.CORE);
        List<CveCoverageRow> rows = jdbc.query(coverageSql(canonical, cache.enabled()), (rs, n) -> new CveCoverageRow(rs.getString("bucket"),
                rs.getObject("team_id", UUID.class), rs.getString("label"),
                rs.getInt("outcome_grouped") == 0 ? rs.getString("outcome") : null, rs.getInt("assets"), rs.getInt("occurrences"),
                rs.getInt("open_findings"), rs.getInt("findings"), rs.getInt("stale")), cveId);
        return new CveCoverage(canonical, rows);
    }

    /**
     * One owner bucket of a CVE's OPEN findings for notification (Release 3 C3). {@code findingDigest} is an MD5 over the
     * bucket's sorted finding IDs, so a different finding set gives a different preview hash even when counts match.
     * {@code teamId}, {@code assignmentIds} (the origin assignments the team's ownership came from) and
     * {@code assetNames} (one entry per asset, sorted by name then ID, at most the requested cap) are set on TEAM rows
     * only. Buckets are TEAM, UNOWNED and CONFLICT.
     */
    public record CveNotificationRow(String bucket, UUID teamId, int assets, int openFindings, String findingDigest,
                                     List<UUID> assignmentIds, List<String> assetNames) { }

    /** The envelope of {@link #cveNotificationTargets}; {@code rows} is empty when not canonical. */
    public record CveNotificationTargets(boolean canonical, List<CveNotificationRow> rows) { }

    /**
     * Notifications write permanent evidence, so they always read the live walk, never the effective cache (V22: the
     * cache is never used for correctness-sensitive writes). A component-only finding takes its asset from the
     * component; one with neither asset nor resolvable component is still counted.
     */
    private static final String NOTIFICATION_SQL = """
            WITH fx AS (
                SELECT f.id, COALESCE(f.asset_id, ic.asset_id) AS asset_id, f.ownership_subject_id AS sid
                  FROM findings f
                  JOIN vulnerabilities v ON v.id = f.vulnerability_id
                  LEFT JOIN inventory_components ic ON ic.id = f.component_id
                 WHERE v.external_id = ? AND f.finding_kind = 'VULNERABILITY' AND f.status = 'OPEN'
            ), eff AS (
                SELECT s.sid, e.ownership_status, e.owner_team_id, e.ownership_assignment_id AS assignment_id
                  FROM (SELECT DISTINCT sid FROM fx WHERE sid IS NOT NULL) s
                 CROSS JOIN LATERAL ownership_effective_for(s.sid) e
            ), classified AS (
                SELECT CASE WHEN eff.ownership_status = 'OWNED' AND eff.owner_team_id IS NOT NULL THEN 'TEAM'
                            WHEN eff.ownership_status = 'CONFLICT' THEN 'CONFLICT'
                            ELSE 'UNOWNED' END AS bucket,
                       eff.owner_team_id, eff.assignment_id, fx.id, fx.asset_id
                  FROM fx LEFT JOIN eff ON eff.sid = fx.sid
            ), grouped AS (
                SELECT bucket, CASE WHEN bucket = 'TEAM' THEN owner_team_id END AS team_id, id, asset_id, assignment_id FROM classified
            ), named AS (
                SELECT DISTINCT g.team_id, g.asset_id, a.name
                  FROM grouped g JOIN assets a ON a.id = g.asset_id
                 WHERE g.bucket = 'TEAM'
            )
            SELECT g.bucket, g.team_id, count(DISTINCT g.asset_id) AS assets, count(*) AS open_findings,
                   md5(string_agg(g.id::text, ',' ORDER BY g.id::text)) AS finding_digest,
                   COALESCE(array_agg(DISTINCT g.assignment_id) FILTER (WHERE g.bucket = 'TEAM' AND g.assignment_id IS NOT NULL), '{}'::uuid[]) AS assignment_ids,
                   COALESCE((SELECT (array_agg(n.name ORDER BY n.name, n.asset_id::text))[1:?] FROM named n WHERE n.team_id = g.team_id), '{}'::text[]) AS asset_names
              FROM grouped g
             GROUP BY g.bucket, g.team_id
            """;

    /**
     * OPEN-finding owner buckets of a CVE for the notification preview and export: CORE gate here, live walk once per
     * distinct subject, read-only, never links. Not canonical: no ownership query runs and the rows are empty.
     */
    @Transactional(readOnly = true)
    public CveNotificationTargets cveNotificationTargets(Consumer consumer, String cveId, int assetNameCap) {
        if (!canonical(consumer, Domain.CORE)) return new CveNotificationTargets(false, List.of());
        List<CveNotificationRow> rows = jdbc.query(NOTIFICATION_SQL, (rs, n) -> new CveNotificationRow(rs.getString("bucket"),
                rs.getObject("team_id", UUID.class), rs.getInt("assets"), rs.getInt("open_findings"), rs.getString("finding_digest"),
                List.of((UUID[]) rs.getArray("assignment_ids").getArray()), List.of((String[]) rs.getArray("asset_names").getArray())),
                cveId, assetNameCap);
        return new CveNotificationTargets(true, rows);
    }

    /** Owner-team coverage of a software identity's occurrences, by stable team ID (§3.7); never stored. */
    public record IdentityCoverage(long occurrences, long ownedOccurrences, long unownedOccurrences, long conflictOccurrences, List<UUID> teamIds,
                                   List<TeamOccurrences> byTeam) {
        public IdentityCoverage(long occurrences, long ownedOccurrences, long unownedOccurrences, long conflictOccurrences, List<UUID> teamIds) {
            this(occurrences, ownedOccurrences, unownedOccurrences, conflictOccurrences, teamIds, List.of());
        }
    }

    /** Distinct occurrence subjects owned by one team; the name is joined from {@code team} at read time. */
    public record TeamOccurrences(UUID teamId, String teamName, long occurrences) { }

    @Transactional(readOnly = true)
    public Optional<IdentityCoverage> identityCoverage(UUID softwareIdentityId) {
        if (!canonical(Consumer.INVENTORY, Domain.CLOUD_BOM)) return Optional.empty();
        Map<String, Object> counts = jdbc.queryForMap("""
                SELECT count(DISTINCT ic.ownership_subject_id) AS occurrences,
                       count(DISTINCT ic.ownership_subject_id) FILTER (WHERE e.ownership_status = 'OWNED') AS owned,
                       count(DISTINCT ic.ownership_subject_id) FILTER (WHERE e.ownership_status IS NULL OR e.ownership_status = 'UNOWNED') AS unowned,
                       count(DISTINCT ic.ownership_subject_id) FILTER (WHERE e.ownership_status = 'CONFLICT') AS conflict
                  FROM inventory_components ic
                  LEFT JOIN ownership_effective_assignment e ON e.subject_id = ic.ownership_subject_id
                 WHERE ic.software_identity_id = ? AND ic.ownership_subject_id IS NOT NULL AND ic.component_status = 'ACTIVE'
                """, softwareIdentityId);
        List<UUID> teams = jdbc.queryForList("""
                SELECT DISTINCT e.owner_team_id FROM inventory_components ic
                  JOIN ownership_effective_assignment e ON e.subject_id = ic.ownership_subject_id
                 WHERE ic.software_identity_id = ? AND ic.component_status = 'ACTIVE' AND e.owner_team_id IS NOT NULL
                 ORDER BY 1
                """, UUID.class, softwareIdentityId);
        List<TeamOccurrences> byTeam = jdbc.query("""
                SELECT e.owner_team_id, t.name, count(DISTINCT ic.ownership_subject_id) AS n FROM inventory_components ic
                  JOIN ownership_effective_assignment e ON e.subject_id = ic.ownership_subject_id
                  JOIN team t ON t.id = e.owner_team_id
                 WHERE ic.software_identity_id = ? AND ic.component_status = 'ACTIVE' AND e.ownership_status = 'OWNED'
                 GROUP BY e.owner_team_id, t.name ORDER BY n DESC, t.name
                """, (rs, i) -> new TeamOccurrences(rs.getObject(1, UUID.class), rs.getString(2), rs.getLong(3)), softwareIdentityId);
        return Optional.of(new IdentityCoverage(num(counts.get("occurrences")), num(counts.get("owned")), num(counts.get("unowned")),
                num(counts.get("conflict")), teams, byTeam));
    }

    /** Whether {@code consumer} reads each domain canonically for the current tenant (wave and authority). */
    public Map<Domain, Boolean> canonicalDomains(Consumer consumer) {
        return canonicalByDomain(consumer);
    }

    private Map<Domain, Boolean> canonicalByDomain(Consumer consumer) {
        Map<Domain, Boolean> map = new java.util.EnumMap<>(Domain.class);
        for (Domain domain : Domain.values()) map.put(domain, canonical(consumer, domain));
        return map;
    }

    private static Summary assetSummary(java.sql.ResultSet rs, Map<Domain, Boolean> canonicalByDomain) throws java.sql.SQLException {
        Domain domain = OwnershipAuthorityService.domainFor(rs.getString(2));
        return summary(rs, canonicalByDomain.get(domain), domain.name());
    }

    /**
     * The migration domain that owns a finding kind (plan §15.3). Vulnerability adapter v1 (Release 1) derives a
     * VULNERABILITY finding from its affected asset, so it is CORE; CRYPTO derives through a cryptographic component
     * occurrence (Release 2) and AI findings through AI targets (Release 3), so they stay legacy until those switch.
     */
    public static Domain domainForFindingKind(String findingKind) {
        if ("VULNERABILITY".equals(findingKind)) return Domain.CORE;
        if ("CRYPTO".equals(findingKind)) return Domain.CLOUD_BOM;
        return Domain.AI_GRID;
    }

    /** Domain-aware finding envelope: each row is canonical only when its own kind's domain is canonical. */
    @Transactional(readOnly = true)
    public List<Summary> forFindings(List<UUID> findingIds) {
        return forFindings(Consumer.FINDINGS, findingIds);
    }

    /**
     * The finding envelope for another finding consumer (campaign members read under {@link Consumer#CAMPAIGNS},
     * Phase 0B §4.5). With that consumer's read wave off it returns the legacy labels and runs no ownership query.
     */
    @Transactional(readOnly = true)
    public List<Summary> forFindings(Consumer consumer, List<UUID> findingIds) {
        List<UUID> ids = bounded(findingIds);
        if (ids.isEmpty()) return List.of();
        Map<Domain, Boolean> canonicalByDomain = canonicalByDomain(consumer);
        if (!canonicalByDomain.containsValue(true)) {
            // Nothing canonical yet: skip the effective walk and return the legacy labels only.
            return order(ids, jdbc.query("SELECT id, finding_kind, owner_group FROM findings WHERE id = ANY (?::uuid[])",
                    (rs, row) -> legacy(rs.getObject(1, UUID.class), domainForFindingKind(rs.getString(2)).name(), rs.getString(3)),
                    array(ids)));
        }
        List<Summary> rows = jdbc.query("""
                SELECT f.id, f.finding_kind, f.ownership_subject_id, e.owner_team_id, t.name, e.ownership_status, e.ownership_origin_subject_id,
                       e.ownership_assignment_id, e.ownership_source_kind, e.ownership_resolved_at, e.ownership_stale, e.inheritance_depth,
                       f.owner_group
                  FROM findings f
                  LEFT JOIN ownership_effective_assignment e ON e.subject_id = f.ownership_subject_id
                  LEFT JOIN team t ON t.id = e.owner_team_id
                 WHERE f.id = ANY (?::uuid[])
                """, (rs, row) -> {
                    Domain domain = domainForFindingKind(rs.getString(2));
                    return summary(rs, canonicalByDomain.get(domain), domain.name());
                }, array(ids));
        return order(ids, withAiConflicts(rows));
    }

    /**
     * Owner-team / status filter for the inventory or findings consumer (stable team IDs only). Returns an empty
     * page while the consumer is not canonical, because legacy rows cannot be filtered by canonical team. An unlinked
     * row counts as UNOWNED. With the effective cache on, a row matches on its cached result, which may lag a change
     * by the propagation delay; a linked row whose cache entry does not exist yet matches no team or status.
     */
    @Transactional(readOnly = true)
    public List<UUID> filter(Consumer consumer, UUID teamId, String status, int limit, UUID after) {
        if (!canonical(consumer, Domain.CORE)) return List.of();
        String table = consumer == Consumer.INVENTORY ? "assets" : "findings";
        // Release 1 filters CORE rows only; later-domain findings are pending migration and never canonical-filterable.
        String openOnly = consumer == Consumer.FINDINGS ? " AND x.status = 'OPEN' AND x.finding_kind = 'VULNERABILITY'"
                : " AND x.type IN ('APPLICATION','HOST')";
        int page = Math.max(1, Math.min(limit, MAX_IDS));
        if (cache.enabled()) {
            // Team filter drives from the cache's team index; status filter from the base table's order.
            String sql = "SELECT x.id FROM " + table + " x LEFT JOIN ownership_effective_cache c"
                    + " ON c.subject_id = x.ownership_subject_id AND c.role = 'TECHNICAL_OWNER'"
                    + " WHERE (?::uuid IS NULL OR c.owner_team_id = ?)"
                    + " AND (?::text IS NULL OR CASE WHEN x.ownership_subject_id IS NULL THEN 'UNOWNED' ELSE c.ownership_status END = ?)"
                    + " AND (?::uuid IS NULL OR x.id > ?)" + openOnly + " ORDER BY x.id LIMIT ?";
            return jdbc.queryForList(sql, UUID.class, teamId, teamId, status, status, after, after, page);
        }
        String sql = "SELECT x.id FROM " + table + " x LEFT JOIN ownership_effective_assignment e ON e.subject_id = x.ownership_subject_id"
                + " WHERE (?::uuid IS NULL OR e.owner_team_id = ?) AND (?::text IS NULL OR COALESCE(e.ownership_status, 'UNOWNED') = ?)"
                + " AND (?::uuid IS NULL OR x.id > ?)" + openOnly + " ORDER BY x.id LIMIT ?";
        return jdbc.queryForList(sql, UUID.class, teamId, teamId, status, status, after, after, page);
    }

    /** True when the findings list reads canonical ownership for the current tenant (the findings wave and CORE authority). */
    public boolean findingsCanonical() {
        return canonical(Consumer.FINDINGS, Domain.CORE);
    }

    /** Whether the effective cache backs list reads (so a list query may join it instead of walking live). */
    public boolean cacheEnabled() {
        return cache.enabled();
    }

    /**
     * Subquery selecting the IDs of CORE (VULNERABILITY) findings whose effective owner team and/or status match, for
     * the findings list's projection filter (plan §9.7). It binds {@code :ownershipTeamId} and {@code :ownershipStatus}
     * (either may be null). With the effective cache on the statement is shaped by the filters actually set, so a team
     * filter drives from the cache's {@code (owner_team_id, ownership_status)} index and never scans the findings
     * table (Release 3 F2); an OR-null predicate would hide the filter from the planner. Without the cache it walks the
     * live view. Rejected with 409 while findings ownership is not canonical: legacy owner labels cannot be filtered
     * by canonical team.
     */
    public String findingFilterSubquery(UUID teamId, String status) {
        if (!canonical(Consumer.FINDINGS, Domain.CORE)) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.CONFLICT,
                    "Owner team and ownership status filters are available once findings ownership is canonical");
        }
        if (status != null && !Set.of("OWNED", "UNOWNED", "CONFLICT").contains(status)) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST,
                    "Unknown ownership status");
        }
        if (!cache.enabled()) {
            return "SELECT f.id FROM findings f LEFT JOIN ownership_effective_assignment e ON e.subject_id = f.ownership_subject_id"
                    + " WHERE f.finding_kind = 'VULNERABILITY'"
                    + " AND (CAST(:ownershipTeamId AS uuid) IS NULL OR e.owner_team_id = :ownershipTeamId)"
                    + " AND (CAST(:ownershipStatus AS text) IS NULL OR COALESCE(e.ownership_status, 'UNOWNED') = :ownershipStatus)";
        }
        if (teamId != null) {
            // A team is only ever OWNED, so the team index answers it; a status refines within the team.
            return "SELECT f.id FROM ownership_effective_cache c JOIN findings f ON f.ownership_subject_id = c.subject_id"
                    + " AND f.finding_kind = 'VULNERABILITY' WHERE c.role = 'TECHNICAL_OWNER' AND c.owner_team_id = :ownershipTeamId"
                    + (status == null ? "" : " AND c.ownership_status = :ownershipStatus");
        }
        if ("UNOWNED".equals(status)) {
            // An unlinked finding is UNOWNED; a linked one is UNOWNED on its cached result (a missing row matches nothing).
            return "SELECT f.id FROM findings f LEFT JOIN ownership_effective_cache c ON c.subject_id = f.ownership_subject_id"
                    + " AND c.role = 'TECHNICAL_OWNER' WHERE f.finding_kind = 'VULNERABILITY'"
                    + " AND (f.ownership_subject_id IS NULL OR c.ownership_status = :ownershipStatus)";
        }
        return "SELECT f.id FROM ownership_effective_cache c JOIN findings f ON f.ownership_subject_id = c.subject_id"
                + " AND f.finding_kind = 'VULNERABILITY' WHERE c.role = 'TECHNICAL_OWNER' AND c.ownership_status = :ownershipStatus";
    }

    @Transactional(readOnly = true)
    public Coverage coverage(Consumer consumer) {
        return coverage(consumer, null, null);
    }

    /**
     * Coverage for any consumer (Release 3 F5), optionally segmented. INVENTORY counts assets, AI counts AI artifacts and
     * FINDINGS, CAMPAIGNS and TICKETS count open findings. {@code subjectType} narrows to rows whose ownership subject has
     * that type (an asset's own type for INVENTORY); {@code findingKind} picks the finding kind (default VULNERABILITY)
     * and so the domain whose authority decides the state. Without a segment the Release 1 CORE scope applies.
     */
    @Transactional(readOnly = true)
    public Coverage coverage(Consumer consumer, String subjectType, String findingKind) {
        String table;
        String scope;
        Domain domain;
        List<Object> args = new java.util.ArrayList<>();
        switch (consumer) {
            case INVENTORY -> {
                table = "assets";
                if (subjectType == null) {
                    // Release 1 counts CORE rows only: APPLICATION/HOST assets.
                    scope = " WHERE x.type IN ('APPLICATION','HOST')";
                    domain = Domain.CORE;
                } else {
                    scope = " WHERE x.type = ?";
                    args.add(subjectType);
                    domain = OwnershipAuthorityService.domainFor(subjectType);
                }
            }
            case AI -> {
                table = "ai_security_artifacts";
                scope = " WHERE true";
                domain = Domain.AI_GRID;
            }
            default -> {
                String kind = findingKind == null ? "VULNERABILITY" : findingKind;
                table = "findings";
                scope = " WHERE x.status = 'OPEN' AND x.finding_kind = ?";
                args.add(kind);
                domain = domainForFindingKind(kind);
            }
        }
        if (subjectType != null && consumer != Consumer.INVENTORY) {
            scope += " AND EXISTS (SELECT 1 FROM ownership_subject s WHERE s.id = x.ownership_subject_id AND s.subject_type = ?)";
            args.add(subjectType);
        }
        boolean canonical = canonical(consumer, domain);
        String sql;
        if (cache.enabled()) {
            // AI artifacts are a small family against a cache that also holds every inventory and occurrence subject, so
            // a hash join scans the whole cache (2.8 s at 250,000 artifacts over 5 million rows, Release 3 F7). The
            // LATERAL probe keeps it to one primary-key lookup per artifact.
            String cacheJoin = consumer == Consumer.AI
                    ? " LEFT JOIN LATERAL (SELECT c.subject_id, c.ownership_status, c.invalidated_at FROM ownership_effective_cache c"
                            + " WHERE c.subject_id = x.ownership_subject_id AND c.role = 'TECHNICAL_OWNER' LIMIT 1) c ON true"
                    : " LEFT JOIN ownership_effective_cache c ON c.subject_id = x.ownership_subject_id AND c.role = 'TECHNICAL_OWNER'";
            sql = "SELECT count(*) FILTER (WHERE c.ownership_status = 'OWNED') AS owned,"
                    + " count(*) FILTER (WHERE c.ownership_status = 'UNOWNED') AS unowned,"
                    + " count(*) FILTER (WHERE c.ownership_status = 'CONFLICT') AS conflict,"
                    + " count(*) FILTER (WHERE x.ownership_subject_id IS NULL) AS unlinked,"
                    + " count(*) FILTER (WHERE x.ownership_subject_id IS NOT NULL AND (c.subject_id IS NULL OR c.invalidated_at IS NOT NULL)) AS refreshing"
                    + " FROM " + table + " x" + cacheJoin + scope;
        } else {
            sql = "SELECT count(*) FILTER (WHERE e.ownership_status = 'OWNED') AS owned,"
                    + " count(*) FILTER (WHERE x.ownership_subject_id IS NOT NULL AND (e.ownership_status = 'UNOWNED' OR e.ownership_status IS NULL)) AS unowned,"
                    + " count(*) FILTER (WHERE e.ownership_status = 'CONFLICT') AS conflict,"
                    + " count(*) FILTER (WHERE x.ownership_subject_id IS NULL) AS unlinked,"
                    + " 0 AS refreshing"
                    + " FROM " + table + " x LEFT JOIN ownership_effective_assignment e ON e.subject_id = x.ownership_subject_id" + scope;
        }
        Map<String, Object> row = jdbc.queryForMap(sql, args.toArray());
        return new Coverage(canonical ? "CANONICAL" : "LEGACY_PENDING_MIGRATION", num(row.get("owned")), num(row.get("unowned")),
                num(row.get("conflict")), num(row.get("unlinked")), num(row.get("refreshing")));
    }

    /** One bucket of the exceptions dashboard; {@code teamId} is null for exceptions with no current owner team. */
    public record ExceptionTeamRow(UUID teamId, String teamName, String exceptionType, long count) { }

    /** Exceptions by current owner team and type; no rows while the findings read is not canonical. */
    public record ExceptionsByTeam(String authorityState, List<ExceptionTeamRow> rows) { }

    /**
     * Suppressed VULNERABILITY findings counted by their <em>current</em> owner team and exception type (Release 3 F5);
     * a suppressed finding with no exception type reads as DEFERRED. Owner names are joined at read time. Legacy labels
     * cannot be bucketed by canonical team, so while CORE is not canonical for the findings consumer the rows are empty.
     */
    @Transactional(readOnly = true)
    public ExceptionsByTeam exceptionsByTeam() {
        if (!canonical(Consumer.FINDINGS, Domain.CORE)) return new ExceptionsByTeam("LEGACY_PENDING_MIGRATION", List.of());
        String teamId = cache.enabled() ? "c.owner_team_id" : "e.owner_team_id";
        String join = cache.enabled()
                ? " LEFT JOIN ownership_effective_cache c ON c.subject_id = f.ownership_subject_id AND c.role = 'TECHNICAL_OWNER'"
                : " LEFT JOIN ownership_effective_assignment e ON e.subject_id = f.ownership_subject_id";
        List<ExceptionTeamRow> rows = jdbc.query("SELECT " + teamId + " AS team_id, t.name, COALESCE(f.exception_type, 'DEFERRED') AS exception_type,"
                + " count(*) AS n FROM findings f" + join + " LEFT JOIN team t ON t.id = " + teamId
                + " WHERE f.status = 'SUPPRESSED' AND f.finding_kind = 'VULNERABILITY'"
                + " GROUP BY 1, 2, 3 ORDER BY t.name NULLS LAST, 3",
                (rs, n) -> new ExceptionTeamRow(rs.getObject("team_id", UUID.class), rs.getString("name"), rs.getString("exception_type"), rs.getLong("n")));
        return new ExceptionsByTeam("CANONICAL", rows);
    }

    private static Summary summary(java.sql.ResultSet rs, boolean canonical, String domain) throws java.sql.SQLException {
        UUID id = rs.getObject(1, UUID.class);
        UUID subject = rs.getObject(3, UUID.class);
        if (!canonical) return legacy(id, domain, rs.getString(13));
        Timestamp resolved = rs.getTimestamp(10);
        // Unlinked means no canonical subject, which is UNOWNED; a linked row with no result yet keeps a null status.
        String status = subject == null ? "UNOWNED" : rs.getString(6);
        return new Summary(id, domain, "CANONICAL", subject, rs.getObject(4, UUID.class), rs.getString(5), status,
                rs.getObject(7, UUID.class), rs.getObject(8, UUID.class), rs.getString(9), resolved == null ? null : resolved.toInstant(),
                (Boolean) rs.getObject(11), rs.getObject(12) == null ? null : rs.getInt(12), null);
    }

    /**
     * An unlinked AI finding whose targets have different owners is CONFLICT, not UNOWNED (§6.11 rule 4): the adapter
     * leaves it unlinked, so the effective join alone would read it as unowned.
     */
    private List<Summary> withAiConflicts(List<Summary> rows) {
        List<UUID> candidates = rows.stream().filter(r -> Domain.AI_GRID.name().equals(r.authorityDomain())
                && "CANONICAL".equals(r.authorityState()) && r.subjectId() == null).map(Summary::objectId).toList();
        if (candidates.isEmpty()) return rows;
        Set<UUID> conflicts = findingSubjects.aiConflicts(candidates);
        if (conflicts.isEmpty()) return rows;
        return rows.stream().map(r -> !conflicts.contains(r.objectId()) ? r : new Summary(r.objectId(), r.authorityDomain(), r.authorityState(),
                null, null, null, "CONFLICT", null, null, null, null, null, null, null)).toList();
    }

    private static Summary legacy(UUID id, String domain, String legacyLabel) {
        return new Summary(id, domain, "LEGACY_PENDING_MIGRATION", null, null, null, null, null, null, null, null, null, null, legacyLabel);
    }

    private static List<UUID> bounded(List<UUID> ids) {
        if (ids == null) return List.of();
        if (ids.size() > MAX_IDS) throw new org.springframework.web.server.ResponseStatusException(
                org.springframework.http.HttpStatus.BAD_REQUEST, "At most " + MAX_IDS + " ids per request");
        return ids.stream().distinct().toList();
    }

    private static List<Summary> order(List<UUID> ids, List<Summary> rows) {
        Map<UUID, Summary> byId = new LinkedHashMap<>();
        rows.forEach(r -> byId.put(r.objectId(), r));
        return ids.stream().map(byId::get).filter(java.util.Objects::nonNull).toList();
    }

    private static String array(List<UUID> ids) {
        return "{" + ids.stream().map(UUID::toString).collect(Collectors.joining(",")) + "}";
    }

    private static Set<String> parse(String csv) {
        if (csv == null || csv.isBlank()) return Set.of();
        return Arrays.stream(csv.split(",")).map(String::strip).filter(s -> !s.isEmpty()).collect(Collectors.toUnmodifiableSet());
    }

    private static long num(Object value) {
        return value == null ? 0 : ((Number) value).longValue();
    }
}
