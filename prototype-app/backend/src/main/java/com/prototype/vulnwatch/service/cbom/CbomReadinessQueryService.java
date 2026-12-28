package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Reads of application PQC readiness (plan B4): keyset list, summary and detail. Writes stay in the readiness service. */
@Service
public class CbomReadinessQueryService {

    public static final int MAX_PAGE = 200;
    private static final Set<String> STATES = Set.of("NO_CRYPTO_EVIDENCE", "QUANTUM_VULNERABLE", "CLASSICALLY_WEAK", "IN_TRANSITION", "INSUFFICIENT_EVIDENCE", "PQC_READY");
    private static final Set<String> CRITICALITIES = Set.of("LOW", "MEDIUM", "HIGH", "CRITICAL");
    /** Worst first: what needs work leads the list. */
    private static final String RANK = """
            case r.state when 'QUANTUM_VULNERABLE' then 0 when 'CLASSICALLY_WEAK' then 1 when 'NO_CRYPTO_EVIDENCE' then 2
                         when 'INSUFFICIENT_EVIDENCE' then 2 when 'IN_TRANSITION' then 3 else 4 end""";

    public record Filter(String state, String department, String environment, String criticality, UUID ownerTeamId,
                         Boolean hndl, String q) {
        public Filter {
            state = upper(state);
            criticality = upper(criticality);
            if (state != null && !STATES.contains(state)) throw new IllegalArgumentException("Unknown readiness state: " + state);
            if (criticality != null && !CRITICALITIES.contains(criticality)) {
                throw new IllegalArgumentException("Unknown criticality: " + criticality);
            }
            department = blank(department);
            environment = blank(environment);
            q = blank(q);
        }
    }

    public record Row(UUID assetId, String name, String identifier, String type, String department, String environment,
                      String criticality, UUID ownerTeamId, String ownerTeamName, String state, String noEvidenceReason,
                      int vulnerableKeyEstablishment, int vulnerableSignature, int weakAlgorithms, boolean hndlExposed,
                      int confidence, LocalDate nextDeadline, int blockerCount, String libraryStatus, Instant computedAt) { }

    public record Page(List<Row> items, String nextCursor) { }

    public record Detail(Row application, JsonNode functionCounts, JsonNode blockers, JsonNode libraries, int completeness,
                         Integer freshnessDays, int coverage, List<UUID> sourceBomIds, Instant newestCbomAt, String profileId,
                         Integer profileVersion, Integer dataSecrecyYears) { }

    public record DepartmentCount(String department, Map<String, Integer> states, int hndlExposed) { }

    public record Summary(int applications, Map<String, Integer> states, int hndlExposed, LocalDate nextDeadline,
                          int averageConfidence, List<DepartmentCount> departments) { }

    public record PortfolioGroup(String group, String label, int applications, Map<String, Integer> states, int hndlExposed,
                                 int averageConfidence) { }

    public record Portfolio(String groupBy, List<PortfolioGroup> groups) { }

    public record TrendPoint(LocalDate date, Map<String, Integer> states, int hndlExposed) { }

    /** Readiness grouped for the portfolio heatmap. */
    private static final Map<String, String> GROUPS = Map.of(
            "department", "coalesce(x.department, '')",
            "environment", "coalesce(x.environment, '')",
            "businessCriticality", "coalesce(x.business_criticality, '')",
            "ownerTeam", "coalesce(x.owner_team_id::text, '')");

    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;

    public CbomReadinessQueryService(JdbcTemplate jdbc, ObjectMapper mapper) {
        this.jdbc = jdbc;
        this.mapper = mapper;
    }

    private static final String SELECT = """
            select * from (select a.id, a.name, a.identifier, a.type, a.department, a.environment, a.business_criticality,
                   c.owner_team_id, t.name team_name, r.state, r.no_evidence_reason, r.vulnerable_key_establishment,
                   r.vulnerable_signature, r.weak_algorithms, r.hndl_exposed, r.confidence, r.next_deadline, r.blocker_count,
                   r.library_status, r.computed_at, r.function_counts::text function_counts, r.blockers::text blockers,
                   r.libraries::text libraries, r.completeness, r.freshness_days, r.coverage, r.source_bom_ids, r.newest_cbom_at,
                   r.profile_id, r.profile_version, a.data_secrecy_years, %s rank
              from cbom_application_readiness r
              join assets a on a.id = r.asset_id and a.tenant_id = r.tenant_id
              left join ownership_effective_cache c on c.subject_id = a.ownership_subject_id and c.tenant_id = a.tenant_id
                   and c.role = 'TECHNICAL_OWNER'
              left join team t on t.id = c.owner_team_id and t.tenant_id = c.tenant_id
             where r.tenant_id = ? and a.state = 'ACTIVE') x
            """.formatted(RANK);

    @Transactional(readOnly = true)
    public Page list(Tenant tenant, Filter filter, String cursor, int limit) {
        int size = Math.max(1, Math.min(MAX_PAGE, limit));
        StringBuilder sql = new StringBuilder(SELECT).append(" where true");
        List<Object> args = new ArrayList<>();
        args.add(tenant.getId());
        where(filter, sql, args);
        if (cursor != null && !cursor.isBlank()) {
            String[] parts = decode(cursor);
            sql.append(" and (x.rank, lower(x.name), x.id) > (?, ?, ?)");
            args.add(Integer.parseInt(parts[0]));
            args.add(parts[1]);
            args.add(UUID.fromString(parts[2]));
        }
        sql.append(" order by x.rank, lower(x.name), x.id limit ?");
        args.add(size + 1);
        List<Row> rows = new ArrayList<>();
        List<Integer> ranks = new ArrayList<>();
        jdbc.query(sql.toString(), rs -> {
            rows.add(row(rs));
            ranks.add(rs.getInt("rank"));
        }, args.toArray());
        String next = null;
        if (rows.size() > size) {
            rows.remove(size);
            Row last = rows.get(size - 1);
            next = encode(ranks.get(size - 1) + "|" + last.name().toLowerCase(Locale.ROOT) + "|" + last.assetId());
        }
        return new Page(List.copyOf(rows), next);
    }

    @Transactional(readOnly = true)
    public Optional<Detail> detail(Tenant tenant, UUID assetId) {
        List<Detail> found = jdbc.query(SELECT + " where x.id = ?", (rs, n) -> new Detail(row(rs), json(rs, "function_counts"),
                json(rs, "blockers"), json(rs, "libraries"), rs.getInt("completeness"), (Integer) rs.getObject("freshness_days"),
                rs.getInt("coverage"), uuids(rs), instant(rs, "newest_cbom_at"), rs.getString("profile_id"),
                (Integer) rs.getObject("profile_version"), integer(rs.getObject("data_secrecy_years"))), tenant.getId(), assetId);
        return found.stream().findFirst();
    }

    @Transactional(readOnly = true)
    public Summary summary(Tenant tenant, Filter filter) {
        StringBuilder sql = new StringBuilder("select coalesce(x.department, '') department, x.state, count(*) n, "
                + "count(*) filter (where x.hndl_exposed) hndl, min(x.next_deadline) deadline, sum(x.confidence) confidence from (")
                .append(SELECT).append(" where true");
        List<Object> args = new ArrayList<>();
        args.add(tenant.getId());
        where(filter, sql, args);
        sql.append(") x group by 1, 2 order by 1, 2");
        Map<String, Integer> states = new LinkedHashMap<>();
        for (String state : List.of("QUANTUM_VULNERABLE", "CLASSICALLY_WEAK", "NO_CRYPTO_EVIDENCE", "IN_TRANSITION", "INSUFFICIENT_EVIDENCE", "PQC_READY")) states.put(state, 0);
        Map<String, DepartmentCount> departments = new LinkedHashMap<>();
        int[] totals = {0, 0, 0};
        LocalDate[] deadline = {null};
        jdbc.query(sql.toString(), rs -> {
            String department = rs.getString("department");
            String state = rs.getString("state");
            int n = rs.getInt("n");
            int hndl = rs.getInt("hndl");
            states.merge(state, n, Integer::sum);
            totals[0] += n;
            totals[1] += hndl;
            totals[2] += rs.getInt("confidence");
            java.sql.Date due = rs.getDate("deadline");
            if (due != null && (deadline[0] == null || due.toLocalDate().isBefore(deadline[0]))) deadline[0] = due.toLocalDate();
            DepartmentCount current = departments.computeIfAbsent(department, key -> new DepartmentCount(key, new LinkedHashMap<>(), 0));
            current.states().merge(state, n, Integer::sum);
            departments.put(department, new DepartmentCount(department, current.states(), current.hndlExposed() + hndl));
        }, args.toArray());
        return new Summary(totals[0], states, totals[1], deadline[0], totals[0] == 0 ? 0 : Math.round((float) totals[2] / totals[0]),
                List.copyOf(departments.values()));
    }

    @Transactional(readOnly = true)
    public Portfolio portfolio(Tenant tenant, String groupBy) {
        String key = groupBy == null || groupBy.isBlank() ? "department" : groupBy.trim();
        String expression = GROUPS.get(key);
        if (expression == null) throw new IllegalArgumentException("groupBy must be one of " + new java.util.TreeSet<>(GROUPS.keySet()) + ".");
        Map<String, PortfolioGroup> groups = new LinkedHashMap<>();
        jdbc.query("select " + expression + " grp, max(coalesce(x.team_name, '')) label, x.state, count(*) n, "
                + "count(*) filter (where x.hndl_exposed) hndl, sum(x.confidence) confidence from (" + SELECT
                + ") x group by 1, 3 order by 1, 3", rs -> {
            String group = rs.getString("grp");
            String label = "ownerTeam".equals(key) ? (group.isEmpty() ? "Unowned" : rs.getString("label"))
                    : group.isEmpty() ? "Not set" : group;
            PortfolioGroup current = groups.getOrDefault(group, new PortfolioGroup(group, label, 0, new LinkedHashMap<>(), 0, 0));
            int n = rs.getInt("n");
            current.states().merge(rs.getString("state"), n, Integer::sum);
            // averageConfidence holds the running sum until the groups are complete.
            groups.put(group, new PortfolioGroup(group, label, current.applications() + n, current.states(),
                    current.hndlExposed() + rs.getInt("hndl"), current.averageConfidence() + rs.getInt("confidence")));
        }, tenant.getId());
        List<PortfolioGroup> out = groups.values().stream().map(group -> new PortfolioGroup(group.group(), group.label(),
                group.applications(), group.states(), group.hndlExposed(),
                group.applications() == 0 ? 0 : Math.round((float) group.averageConfidence() / group.applications()))).toList();
        return new Portfolio(key, out);
    }

    /** Daily snapshot totals, oldest first, summed over departments. */
    @Transactional(readOnly = true)
    public List<TrendPoint> trend(Tenant tenant, int days) {
        int window = Math.max(1, Math.min(730, days));
        Map<LocalDate, TrendPoint> points = new LinkedHashMap<>();
        jdbc.query("""
                select snapshot_date, state, sum(applications) n, sum(hndl_exposed) hndl from cbom_readiness_snapshots
                 where tenant_id = ? and snapshot_date > current_date - ?
                 group by 1, 2 order by 1, 2
                """, rs -> {
            LocalDate date = rs.getDate("snapshot_date").toLocalDate();
            TrendPoint point = points.computeIfAbsent(date, key -> new TrendPoint(key, new LinkedHashMap<>(), 0));
            point.states().put(rs.getString("state"), rs.getInt("n"));
            points.put(date, new TrendPoint(date, point.states(), point.hndlExposed() + rs.getInt("hndl")));
        }, tenant.getId(), window);
        return List.copyOf(points.values());
    }

    private static void where(Filter filter, StringBuilder sql, List<Object> args) {
        if (filter == null) return;
        if (filter.state() != null) { sql.append(" and x.state = ?"); args.add(filter.state()); }
        if (filter.department() != null) { sql.append(" and lower(x.department) = lower(?)"); args.add(filter.department()); }
        if (filter.environment() != null) { sql.append(" and lower(x.environment) = lower(?)"); args.add(filter.environment()); }
        if (filter.criticality() != null) { sql.append(" and x.business_criticality = ?"); args.add(filter.criticality()); }
        if (filter.ownerTeamId() != null) { sql.append(" and x.owner_team_id = ?"); args.add(filter.ownerTeamId()); }
        if (filter.hndl() != null) { sql.append(" and x.hndl_exposed = ?"); args.add(filter.hndl()); }
        if (filter.q() != null) {
            sql.append(" and (x.name ilike ? escape '\\' or x.identifier ilike ? escape '\\')");
            String like = "%" + filter.q().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
            args.add(like);
            args.add(like);
        }
    }

    private Row row(ResultSet rs) throws SQLException {
        java.sql.Date due = rs.getDate("next_deadline");
        return new Row(rs.getObject("id", UUID.class), rs.getString("name"), rs.getString("identifier"), rs.getString("type"),
                rs.getString("department"), rs.getString("environment"), rs.getString("business_criticality"),
                rs.getObject("owner_team_id", UUID.class), rs.getString("team_name"), rs.getString("state"),
                rs.getString("no_evidence_reason"), rs.getInt("vulnerable_key_establishment"), rs.getInt("vulnerable_signature"),
                rs.getInt("weak_algorithms"), rs.getBoolean("hndl_exposed"), rs.getInt("confidence"),
                due == null ? null : due.toLocalDate(), rs.getInt("blocker_count"), rs.getString("library_status"),
                instant(rs, "computed_at"));
    }

    private JsonNode json(ResultSet rs, String column) throws SQLException {
        try {
            return mapper.readTree(rs.getString(column));
        } catch (java.io.IOException e) {
            throw new SQLException("Unreadable " + column, e);
        }
    }

    private static List<UUID> uuids(ResultSet rs) throws SQLException {
        java.sql.Array array = rs.getArray("source_bom_ids");
        if (array == null) return List.of();
        List<UUID> out = new ArrayList<>();
        for (Object value : (Object[]) array.getArray()) out.add((UUID) value);
        return List.copyOf(out);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        java.sql.Timestamp at = rs.getTimestamp(column);
        return at == null ? null : at.toInstant();
    }

    private static Integer integer(Object value) {
        return value == null ? null : ((Number) value).intValue();
    }

    private static String encode(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String[] decode(String cursor) {
        try {
            // The name may itself contain '|': the rank ends at the first separator, the id starts after the last.
            String value = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            int first = value.indexOf('|');
            int last = value.lastIndexOf('|');
            if (first < 0 || first == last) throw new IllegalArgumentException("Invalid cursor");
            String[] parts = {value.substring(0, first), value.substring(first + 1, last), value.substring(last + 1)};
            Integer.parseInt(parts[0]);
            UUID.fromString(parts[2]);
            return parts;
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid cursor", e);
        }
    }

    private static String upper(String value) {
        String trimmed = blank(value);
        return trimmed == null ? null : trimmed.toUpperCase(Locale.ROOT);
    }

    private static String blank(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
