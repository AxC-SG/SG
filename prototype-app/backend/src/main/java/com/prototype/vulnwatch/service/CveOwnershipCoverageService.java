package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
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
 * legacy owner label, never UNOWNED. {@code staleCount} counts findings whose owner cannot be trusted yet: a stale owner
 * claim on the live walk, or a subject awaiting a cache refresh (kept out of the buckets) when the effective cache is on. {@code exceptionStates} comes from {@link CampaignOutcomeClassifier#sql}.
 */
@Service
public class CveOwnershipCoverageService {

    public record CoverageBucket(String bucket /* TEAM|UNOWNED|CONFLICT|PENDING_MIGRATION */, UUID teamId, String teamName,
                                 int assets, int occurrences, int openFindings, Map<String, Integer> exceptionStates) { }

    public record CveOwnershipCoverage(String cveId, boolean canonical, List<CoverageBucket> buckets, int staleCount) { }

    /** Exception outcomes reported per bucket; the active and closed outcomes are not exception states. */
    private static final Set<String> EXCEPTION_OUTCOMES = Set.of("FALSE_POSITIVE", "ACCEPTED_RISK", "SUPPRESSED");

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

        OwnershipReadAdapter.CveCoverage read = readAdapter.cveCoverage(Consumer.CAMPAIGNS, cveId);
        boolean canonical = read.canonical();
        Map<String, Row> rows = new LinkedHashMap<>();
        int stale = 0;
        for (OwnershipReadAdapter.CveCoverageRow r : read.rows()) {
            if ("REFRESHING".equals(r.bucket())) {
                // Owner not yet known (cache row missing or invalidated): not a bucket, counted as stale.
                if (r.outcome() == null) stale += r.stale();
                continue;
            }
            Row row = rows.computeIfAbsent(r.bucket() + "|" + r.teamId() + "|" + r.label(), k -> new Row(r.bucket(), r.teamId(), r.label()));
            if (r.outcome() != null) {
                if (EXCEPTION_OUTCOMES.contains(r.outcome())) row.states.put(r.outcome(), r.findings());
            } else {
                row.assets = r.assets();
                row.occurrences = r.occurrences();
                row.open = r.openFindings();
                stale += r.stale();
            }
        }

        Map<UUID, String> names = teamNames(rows.values().stream().map(r -> r.teamId).filter(Objects::nonNull).distinct().toList());
        List<CoverageBucket> buckets = new ArrayList<>();
        for (Row row : rows.values()) {
            String name = row.teamId != null ? names.get(row.teamId) : row.label;
            buckets.add(new CoverageBucket(row.bucket, row.teamId, name, row.assets, row.occurrences, row.open, row.states));
        }
        buckets.sort(Comparator.comparingInt((CoverageBucket b) -> order(b.bucket()))
                .thenComparing(b -> b.teamName() == null ? "" : b.teamName(), String.CASE_INSENSITIVE_ORDER)
                .thenComparing(b -> b.teamId() == null ? "" : b.teamId().toString()));
        return new CveOwnershipCoverage(cveId, canonical, List.copyOf(buckets), stale);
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
