package com.prototype.vulnwatch.service;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * AI tools installed on endpoints, for AI Inventory: host software on {@link AiSoftwareCatalog}'s host-application
 * list, from every source that reports installed software (ServiceNow, SCCM, Intune, AWS SSM, GCP VM Manager, CSV).
 * Reads the shared software inventory; nothing is copied into a separate AI store.
 *
 * <p>A machine is a canonical asset (asset linking), so a laptop reported by two sources counts once, with both
 * sources as evidence; an unlinked host is its own machine. Host software is not retired when a source stops
 * reporting a version, so a machine's current version of a tool is the one observed most recently.
 * Runs in the caller's tenant context; RLS keeps every read inside the tenant. Writes nothing.
 */
@Service
@Transactional(readOnly = true)
public class EndpointAiToolsService {

    /** Rows read per request; a tenant past this sees a truncated view, flagged in the response. */
    static final int MAX_ROWS = 50_000;

    /** What this view can and cannot see, shown in the product. */
    public static final String COVERAGE_NOTE = "Shows AI applications that ServiceNow, SCCM, Intune, AWS or GCP report as "
            + "installed. Command-line installs (for example Claude Code or Codex from npm) and editor extensions (for "
            + "example GitHub Copilot in VS Code) are usually not reported as installed applications; the repository "
            + "AI tool config scan covers part of that.";

    public record VersionCount(String version, int machineCount, int openFindings) {}

    public record Tool(String key, String name, String aiSoftwareClass, String aiSoftwareClassLabel, int machineCount,
                       int openFindings, List<VersionCount> versions, List<String> sources, Instant lastObservedAt) {}

    public record Summary(List<Tool> tools, int machineCount, List<String> sources, boolean truncated, String coverageNote) {}

    public record Machine(UUID machineId, UUID assetId, String assetName, String version, List<String> sources,
                          int reportingHosts, int openFindings, Instant lastObservedAt) {}

    public record ToolMachines(Tool tool, List<Machine> machines, boolean truncated) {}

    private record Row(UUID componentId, UUID assetId, String assetName, UUID machineId, String key,
                       String version, Instant lastObservedAt, List<String> sources, int openFindings) {}

    private static final String SELECT = """
            SELECT ic.id AS component_id, ic.asset_id, a.name AS asset_name,
                   coalesce(m.canonical_asset_id, ic.asset_id) AS machine_id,
                   lower(ic.package_name) AS tool_key, ic.version, ic.last_observed_at,
                   (SELECT string_agg(DISTINCT si.source_system, ',') FROM software_instances si
                     WHERE si.inventory_component_id = ic.id) AS sources,
                   (SELECT count(*) FROM findings f WHERE f.component_id = ic.id AND f.status = 'OPEN') AS open_findings
              FROM inventory_components ic
              JOIN assets a ON a.id = ic.asset_id
              LEFT JOIN canonical_asset_member m ON m.asset_id = ic.asset_id
             WHERE a.type = 'HOST' AND a.state = 'ACTIVE' AND ic.retired_at IS NULL
               AND lower(ic.package_name) IN (:hostKeys)
               AND lower(coalesce(ic.ecosystem, '')) NOT IN (:packageEcosystems)
            """;

    private final NamedParameterJdbcTemplate jdbc;

    public EndpointAiToolsService(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Summary summary() {
        List<Row> rows = rows(AiSoftwareCatalog.hostKeys());
        boolean truncated = rows.size() > MAX_ROWS;
        Map<String, Map<UUID, List<Row>>> byToolAndMachine = group(truncated ? rows.subList(0, MAX_ROWS) : rows);
        List<Tool> tools = new ArrayList<>();
        Set<UUID> machines = new TreeSet<>();
        Set<String> sources = new TreeSet<>();
        byToolAndMachine.forEach((key, perMachine) -> {
            tools.add(tool(key, perMachine));
            machines.addAll(perMachine.keySet());
            perMachine.values().forEach(machineRows -> machineRows.forEach(row -> sources.addAll(row.sources())));
        });
        tools.sort(Comparator.comparingInt(Tool::machineCount).reversed().thenComparing(Tool::name));
        return new Summary(tools, machines.size(), List.copyOf(sources), truncated, COVERAGE_NOTE);
    }

    /** Machines running one tool; null when the key is not a catalogued host application or nothing runs it. */
    public ToolMachines machines(String toolKey) {
        String key = AiSoftwareCatalog.hostKey(toolKey);
        if (AiSoftwareCatalog.classifyHost(key) == null) return null;
        List<Row> rows = rows(Set.of(key));
        boolean truncated = rows.size() > MAX_ROWS;
        Map<UUID, List<Row>> perMachine = group(truncated ? rows.subList(0, MAX_ROWS) : rows).get(key);
        if (perMachine == null) return null;
        List<Machine> machines = new ArrayList<>();
        perMachine.forEach((machineId, machineRows) -> {
            Row current = current(machineRows);
            Set<String> sources = new TreeSet<>();
            Set<UUID> hosts = new TreeSet<>();
            machineRows.forEach(row -> {
                sources.addAll(row.sources());
                hosts.add(row.assetId());
            });
            machines.add(new Machine(machineId, current.assetId(), current.assetName(), current.version(),
                    List.copyOf(sources), hosts.size(), current.openFindings(), current.lastObservedAt()));
        });
        machines.sort(Comparator.comparingInt(Machine::openFindings).reversed()
                .thenComparing(Machine::assetName, Comparator.nullsLast(String.CASE_INSENSITIVE_ORDER)));
        return new ToolMachines(tool(key, perMachine), machines, truncated);
    }

    private List<Row> rows(Set<String> keys) {
        MapSqlParameterSource params = new MapSqlParameterSource()
                .addValue("hostKeys", keys)
                .addValue("packageEcosystems", AiSoftwareCatalog.PACKAGE_ECOSYSTEMS)
                .addValue("limit", MAX_ROWS + 1);
        return jdbc.query(SELECT + " ORDER BY ic.last_observed_at DESC, ic.id LIMIT :limit", params, (rs, rowNum) -> {
            Timestamp observed = rs.getTimestamp("last_observed_at");
            String sources = rs.getString("sources");
            return new Row(
                    rs.getObject("component_id", UUID.class),
                    rs.getObject("asset_id", UUID.class),
                    rs.getString("asset_name"),
                    rs.getObject("machine_id", UUID.class),
                    rs.getString("tool_key"),
                    rs.getString("version"),
                    observed == null ? null : observed.toInstant(),
                    sources == null ? List.of() : Arrays.stream(sources.split(",")).filter(s -> !s.isBlank()).toList(),
                    rs.getInt("open_findings"));
        });
    }

    private static Map<String, Map<UUID, List<Row>>> group(List<Row> rows) {
        Map<String, Map<UUID, List<Row>>> grouped = new TreeMap<>();
        for (Row row : rows) {
            grouped.computeIfAbsent(row.key(), ignored -> new LinkedHashMap<>())
                    .computeIfAbsent(row.machineId(), ignored -> new ArrayList<>())
                    .add(row);
        }
        return grouped;
    }

    /** The version a machine runs now: the most recently observed one across its sources. */
    private static Row current(List<Row> machineRows) {
        return machineRows.stream()
                .max(Comparator.comparing(Row::lastObservedAt, Comparator.nullsFirst(Comparator.naturalOrder()))
                        .thenComparing(Row::version, Comparator.nullsFirst(Comparator.naturalOrder())))
                .orElseThrow();
    }

    private static Tool tool(String key, Map<UUID, List<Row>> perMachine) {
        Map<String, int[]> versions = new TreeMap<>(Comparator.nullsLast(Comparator.reverseOrder()));
        Set<String> sources = new TreeSet<>();
        int openFindings = 0;
        Instant last = null;
        for (List<Row> machineRows : perMachine.values()) {
            Row current = current(machineRows);
            int[] counts = versions.computeIfAbsent(current.version() == null ? "Unknown" : current.version(), ignored -> new int[2]);
            counts[0]++;
            counts[1] += current.openFindings();
            openFindings += current.openFindings();
            machineRows.forEach(row -> sources.addAll(row.sources()));
            if (current.lastObservedAt() != null && (last == null || current.lastObservedAt().isAfter(last))) {
                last = current.lastObservedAt();
            }
        }
        List<VersionCount> versionCounts = new ArrayList<>();
        versions.forEach((version, counts) -> versionCounts.add(new VersionCount(version, counts[0], counts[1])));
        versionCounts.sort(Comparator.comparingInt(VersionCount::machineCount).reversed());
        AiSoftwareCatalog.AiSoftwareClass type = AiSoftwareCatalog.classifyHost(key);
        return new Tool(key, displayName(key), type == null ? null : type.name(), type == null ? null : type.label(),
                perMachine.size(), openFindings, versionCounts, List.copyOf(sources), last);
    }

    /** "claude_desktop" → "Claude Desktop"; a few product names keep their own capitalisation. */
    static String displayName(String key) {
        Map<String, String> fixed = Map.of("chatgpt", "ChatGPT", "github_copilot", "GitHub Copilot", "mlflow", "MLflow",
                "litellm", "LiteLLM", "pgvector", "pgvector", "vllm", "vLLM");
        if (fixed.containsKey(key)) return fixed.get(key);
        StringBuilder name = new StringBuilder();
        for (String word : key.split("_")) {
            if (word.isEmpty()) continue;
            if (!name.isEmpty()) name.append(' ');
            name.append(word.substring(0, 1).toUpperCase(Locale.ROOT)).append(word.substring(1));
        }
        return name.toString();
    }
}
