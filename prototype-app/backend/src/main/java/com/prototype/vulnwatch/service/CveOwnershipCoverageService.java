package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.Domain;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Consumer;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Investigation ownership coverage (MVP §12.4): for one CVE, how many assets, occurrences and open findings fall under
 * each affected-owner team, and how many are unowned, in conflict, or pending migration. Buckets are affected owners
 * only; an investigation's lead and coordinating team are a separate concern and never appear here.
 *
 * <p>The read is set-based and read-only. It reads the effective owner of each distinct finding subject (one walk per
 * subject, not per finding), groups by team ID so a rename never splits a bucket, and never links a finding that has
 * no subject yet: such a finding is UNOWNED. Findings are CORE (vulnerability) findings, so the bucket is canonical
 * only when the CAMPAIGNS read wave is on and CORE is CANONICAL; otherwise every row is PENDING_MIGRATION under its
 * legacy owner label, never UNOWNED. {@code exceptionStates} comes from {@link CampaignOutcomeClassifier#sql}.
 */
@Service
public class CveOwnershipCoverageService {

    public record CoverageBucket(String bucket /* TEAM|UNOWNED|CONFLICT|PENDING_MIGRATION */, UUID teamId, String teamName,
                                 int assets, int occurrences, int openFindings, Map<String, Integer> exceptionStates) { }

    public record CveOwnershipCoverage(String cveId, boolean canonical, List<CoverageBucket> buckets, int staleCount) { }

    /** Exception outcomes reported per bucket; the active and closed outcomes are not exception states. */
    private static final Set<String> EXCEPTION_OUTCOMES = Set.of("FALSE_POSITIVE", "ACCEPTED_RISK", "SUPPRESSED");

    private static final String OUTCOME = CampaignOutcomeClassifier.sql("status", "closed_reason", "exception_type", "false", "false");

    static final String CANONICAL_SQL = """
            WITH fx AS (
                SELECT f.status, f.closed_reason, f.exception_type, f.asset_id, f.component_id, f.ownership_subject_id AS sid
                  FROM findings f
                  JOIN vulnerabilities v ON v.id = f.vulnerability_id
                 WHERE v.external_id = ? AND f.finding_kind = 'VULNERABILITY'
            ), eff AS (
                SELECT s.sid, e.ownership_status, e.owner_team_id, COALESCE(e.ownership_stale, false) AS stale
                  FROM (SELECT DISTINCT sid FROM fx WHERE sid IS NOT NULL) s
                 CROSS JOIN LATERAL ownership_effective_for(s.sid) e
            ), classified AS (
                SELECT CASE WHEN eff.ownership_status = 'OWNED' AND eff.owner_team_id IS NOT NULL THEN 'TEAM'
                            WHEN eff.ownership_status = 'CONFLICT' THEN 'CONFLICT'
                            ELSE 'UNOWNED' END AS bucket,
                       CASE WHEN eff.ownership_status = 'OWNED' THEN eff.owner_team_id END AS team_id,
                       NULL::text AS label, COALESCE(eff.stale, false) AS stale,
                       fx.status, fx.asset_id, fx.component_id, %s AS outcome
                  FROM fx LEFT JOIN eff ON eff.sid = fx.sid
            )
            SELECT bucket, team_id, label, outcome, GROUPING(outcome) AS outcome_grouped, count(DISTINCT asset_id) AS assets,
                   count(DISTINCT component_id) AS occurrences, count(*) FILTER (WHERE status = 'OPEN') AS open_findings,
                   count(*) AS findings, count(*) FILTER (WHERE stale) AS stale
              FROM classified
             GROUP BY GROUPING SETS ((bucket, team_id, label), (bucket, team_id, label, outcome))
            """.formatted(OUTCOME);

    private static final String LEGACY_SQL = """
            WITH classified AS (
                SELECT 'PENDING_MIGRATION'::text AS bucket, NULL::uuid AS team_id, f.owner_group AS label, false AS stale,
                       f.status, f.closed_reason, f.exception_type, f.asset_id, f.component_id
                  FROM findings f
                  JOIN vulnerabilities v ON v.id = f.vulnerability_id
                 WHERE v.external_id = ? AND f.finding_kind = 'VULNERABILITY'
            ), outcomes AS (
                SELECT bucket, team_id, label, stale, status, asset_id, component_id, %s AS outcome FROM classified
            )
            SELECT bucket, team_id, label, outcome, GROUPING(outcome) AS outcome_grouped, count(DISTINCT asset_id) AS assets,
                   count(DISTINCT component_id) AS occurrences, count(*) FILTER (WHERE status = 'OPEN') AS open_findings,
                   count(*) AS findings, 0 AS stale
              FROM outcomes
             GROUP BY GROUPING SETS ((bucket, team_id, label), (bucket, team_id, label, outcome))
            """.formatted(OUTCOME);

    private final JdbcTemplate jdbc;
    private final OwnershipReadAdapter readAdapter;

    public CveOwnershipCoverageService(JdbcTemplate jdbc, OwnershipReadAdapter readAdapter) {
        this.jdbc = jdbc;
        this.readAdapter = readAdapter;
    }

    @Transactional(readOnly = true)
    public CveOwnershipCoverage coverage(Tenant tenant, String cveId) {
        if (tenant == null || !Objects.equals(tenant.getId(), TenantContext.getCurrentTenantId())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "CVE not found");
        }
        Integer known = jdbc.queryForObject("SELECT count(*) FROM vulnerabilities WHERE external_id = ?", Integer.class, cveId);
        if (known == null || known == 0) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "CVE not found");

        boolean canonical = readAdapter.canonical(Consumer.CAMPAIGNS, Domain.CORE);
        Map<String, Row> rows = new LinkedHashMap<>();
        int[] stale = {0};
        jdbc.query(canonical ? CANONICAL_SQL : LEGACY_SQL, rs -> {
            String bucket = rs.getString("bucket");
            UUID teamId = rs.getObject("team_id", UUID.class);
            String label = rs.getString("label");
            Row row = rows.computeIfAbsent(bucket + "|" + teamId + "|" + label, k -> new Row(bucket, teamId, label));
            if (rs.getInt("outcome_grouped") == 0) {
                if (EXCEPTION_OUTCOMES.contains(rs.getString("outcome"))) row.states.put(rs.getString("outcome"), rs.getInt("findings"));
            } else {
                row.assets = rs.getInt("assets");
                row.occurrences = rs.getInt("occurrences");
                row.open = rs.getInt("open_findings");
                stale[0] += rs.getInt("stale");
            }
        }, cveId);

        Map<UUID, String> names = teamNames(rows.values().stream().map(r -> r.teamId).filter(Objects::nonNull).distinct().toList());
        List<CoverageBucket> buckets = new ArrayList<>();
        for (Row row : rows.values()) {
            String name = row.teamId != null ? names.get(row.teamId) : row.label;
            buckets.add(new CoverageBucket(row.bucket, row.teamId, name, row.assets, row.occurrences, row.open, row.states));
        }
        buckets.sort(Comparator.comparingInt((CoverageBucket b) -> order(b.bucket()))
                .thenComparing(b -> b.teamName() == null ? "" : b.teamName(), String.CASE_INSENSITIVE_ORDER)
                .thenComparing(b -> b.teamId() == null ? "" : b.teamId().toString()));
        return new CveOwnershipCoverage(cveId, canonical, List.copyOf(buckets), stale[0]);
    }

    private Map<UUID, String> teamNames(List<UUID> ids) {
        Map<UUID, String> names = new TreeMap<>();
        if (ids.isEmpty()) return names;
        String array = "{" + String.join(",", ids.stream().map(UUID::toString).toList()) + "}";
        jdbc.query("SELECT id, name FROM team WHERE id = ANY (?::uuid[])", rs -> {
            names.put(rs.getObject(1, UUID.class), rs.getString(2));
        }, array);
        return names;
    }

    private static int order(String bucket) {
        return switch (bucket) {
            case "TEAM" -> 0;
            case "CONFLICT" -> 1;
            case "UNOWNED" -> 2;
            default -> 3;
        };
    }

    private static final class Row {
        final String bucket;
        final UUID teamId;
        final String label;
        final Map<String, Integer> states = new LinkedHashMap<>();
        int assets;
        int occurrences;
        int open;

        Row(String bucket, UUID teamId, String label) {
            this.bucket = bucket;
            this.teamId = teamId;
            this.label = label;
        }
    }
}
