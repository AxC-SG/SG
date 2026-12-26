package com.prototype.vulnwatch.aisecurity.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * The only writer of {@code ai_artifact_group} and {@code ai_artifact_group_member} (asset dedup requirements §17.4).
 * Groups are derived from keys ({@link AiArtifactGroupKeys}), so there is no review queue: every reconcile rebuilds the
 * same groups from the same artifacts, keeps each group's ID and changes only what differs. Per-artifact rows, their
 * findings and their owners are not touched.
 *
 * <ul>
 *   <li>A1 {@code MCP_ENDPOINT}: every agent-scoped {@code MCP_SERVER} row that reaches the same endpoint, across
 *       providers. Search-managed MCP (no endpoint) is not grouped.</li>
 *   <li>A2 {@code DECLARED_RESOURCE}: declarations of the same digest or versioned identifier in several AI-BOM
 *       sources. Declarations linked to different deployed artifacts are a conflict on the group.</li>
 *   <li>A3 {@code MODEL}: every deployment of one model ({@code MEMBER}) and the agents that use it
 *       ({@code USED_BY}).</li>
 * </ul>
 * Runs in the caller's tenant context and transaction.
 */
@Service
public class AiArtifactGroupService {

    public record Summary(int groups, int members, int created, int removed) {
    }

    public record GroupMember(String memberKind, UUID memberId, String role, String name, String provider, String nativeKind,
                              Map<String, Object> attributes) {
    }

    public record Group(UUID id, String kind, String key, String displayName, Map<String, Object> attributes, int memberCount,
                        int usedByCount, Instant updatedAt) {
    }

    public record GroupDetail(Group group, List<GroupMember> members) {
    }

    private record Desired(String kind, String key, String displayName, Map<String, Object> attributes,
                           Set<String> members) {
    }

    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    public AiArtifactGroupService(JdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public Summary reconcile() {
        jdbc.queryForList("SELECT pg_advisory_xact_lock(hashtext('ai_artifact_group:' || current_setting('app.current_tenant_id', true)))");
        Map<String, Desired> desired = new TreeMap<>();
        mcpEndpoints(desired);
        declaredResources(desired);
        models(desired);

        Map<String, UUID> existing = new HashMap<>();
        Map<String, String> existingState = new HashMap<>();
        jdbc.query("SELECT id, group_kind, group_key, display_name, attributes_json::text FROM ai_artifact_group", rs -> {
            String k = rs.getString(2) + "\u0000" + rs.getString(3);
            existing.put(k, rs.getObject(1, UUID.class));
            existingState.put(k, rs.getString(4) + "\u0000" + normalizeJson(rs.getString(5)));
        });
        int created = 0;
        int removed = 0;
        int members = 0;
        for (Map.Entry<String, Desired> entry : desired.entrySet()) {
            Desired d = entry.getValue();
            String attributes = json(d.attributes());
            UUID id = existing.get(entry.getKey());
            if (id == null) {
                id = UUID.randomUUID();
                jdbc.update("""
                        INSERT INTO ai_artifact_group (id, group_kind, group_key, display_name, attributes_json)
                        VALUES (?, ?, ?, ?, ?::jsonb)
                        """, id, d.kind(), d.key(), truncate(d.displayName(), 512), attributes);
                created++;
            } else if (!(truncate(d.displayName(), 512) + "\u0000" + normalizeJson(attributes)).equals(existingState.get(entry.getKey()))) {
                jdbc.update("UPDATE ai_artifact_group SET display_name = ?, attributes_json = ?::jsonb, updated_at = now() WHERE id = ?",
                        truncate(d.displayName(), 512), attributes, id);
            }
            Set<String> current = new TreeSet<>(jdbc.queryForList(
                    "SELECT member_kind || '|' || member_id || '|' || member_role FROM ai_artifact_group_member WHERE group_id = ?",
                    String.class, id));
            for (String member : current) {
                if (!d.members().contains(member)) {
                    String[] p = member.split("\\|");
                    jdbc.update("DELETE FROM ai_artifact_group_member WHERE group_id = ? AND member_kind = ? AND member_id = ? AND member_role = ?",
                            id, p[0], UUID.fromString(p[1]), p[2]);
                }
            }
            for (String member : d.members()) {
                if (current.contains(member)) continue;
                String[] p = member.split("\\|");
                jdbc.update("INSERT INTO ai_artifact_group_member (group_id, member_kind, member_id, member_role) VALUES (?, ?, ?, ?)",
                        id, p[0], UUID.fromString(p[1]), p[2]);
            }
            members += d.members().size();
        }
        for (Map.Entry<String, UUID> entry : existing.entrySet()) {
            if (!desired.containsKey(entry.getKey())) {
                jdbc.update("DELETE FROM ai_artifact_group WHERE id = ?", entry.getValue());
                removed++;
            }
        }
        return new Summary(desired.size(), members, created, removed);
    }

    // ── A1 ──────────────────────────────────────────────────────────────────────────────────────

    private void mcpEndpoints(Map<String, Desired> desired) {
        Map<String, List<Object[]>> byKey = new TreeMap<>();
        jdbc.query("""
                SELECT id, provider, coalesce(attributes_json ->> 'endpointHost', name),
                       coalesce(attributes_json ->> 'configuredAuthType', attributes_json ->> 'outboundAuthType', (
                           SELECT t.attributes_json ->> 'outboundAuthType'
                             FROM ai_security_relationships r
                             JOIN ai_security_artifacts t ON t.id = r.source_artifact_id
                            WHERE r.target_artifact_id = a.id AND r.relationship_type = 'ROUTES_TO' AND r.active
                            ORDER BY t.id LIMIT 1)),
                       attributes_json ->> 'endpointExposure'
                  FROM ai_security_artifacts a
                 WHERE artifact_type = 'MCP_SERVER' AND active AND native_kind <> 'AZURE_SEARCH_MCP_SERVER'
                 ORDER BY id
                """, rs -> {
            String key = AiArtifactGroupKeys.mcpEndpoint(rs.getString(3));
            if (key != null) {
                byKey.computeIfAbsent(key, k -> new ArrayList<>()).add(new Object[] {
                        rs.getObject(1, UUID.class), rs.getString(2), rs.getString(4), rs.getString(5)});
            }
        });
        byKey.forEach((key, rows) -> {
            Set<String> providers = new TreeSet<>();
            Map<String, Integer> authModes = new TreeMap<>();
            Set<String> exposures = new TreeSet<>();
            Set<String> members = new TreeSet<>();
            for (Object[] row : rows) {
                members.add("ARTIFACT|" + row[0] + "|MEMBER");
                providers.add((String) row[1]);
                authModes.merge(row[2] == null ? "UNKNOWN" : ((String) row[2]).toUpperCase(Locale.ROOT), 1, Integer::sum);
                if (row[3] != null) exposures.add((String) row[3]);
            }
            Map<String, Object> attributes = new LinkedHashMap<>();
            attributes.put("endpoint", key);
            attributes.put("providers", List.copyOf(providers));
            attributes.put("usageCount", rows.size());
            attributes.put("authModes", authModes);
            attributes.put("unauthenticatedUsages", authModes.getOrDefault("NONE", 0));
            attributes.put("exposure", exposures.isEmpty() ? "UNKNOWN" : String.join(",", exposures));
            desired.put("MCP_ENDPOINT\u0000" + key, new Desired("MCP_ENDPOINT", key, key.substring("https://".length()), attributes, members));
        });
    }

    // ── A2 ──────────────────────────────────────────────────────────────────────────────────────

    private void declaredResources(Map<String, Desired> desired) {
        Map<String, List<Object[]>> byKey = new TreeMap<>();
        jdbc.query("""
                SELECT id, resource_kind, identity_kind, identity_value, name, source_id, linked_artifact_id
                  FROM ai_bom_declared_resources ORDER BY id
                """, rs -> {
            String key = AiArtifactGroupKeys.declaredResource(rs.getString(2), rs.getString(3), rs.getString(4));
            if (key != null) {
                byKey.computeIfAbsent(key, k -> new ArrayList<>()).add(new Object[] {rs.getObject(1, UUID.class), rs.getString(5),
                        rs.getObject(6, UUID.class), rs.getObject(7, UUID.class), rs.getString(2), rs.getString(3)});
            }
        });
        byKey.forEach((key, rows) -> {
            Set<String> members = new TreeSet<>();
            Set<UUID> sources = new TreeSet<>();
            Set<UUID> linked = new TreeSet<>();
            for (Object[] row : rows) {
                members.add("DECLARED_RESOURCE|" + row[0] + "|MEMBER");
                if (row[2] != null) sources.add((UUID) row[2]);
                if (row[3] != null) linked.add((UUID) row[3]);
            }
            Map<String, Object> attributes = new LinkedHashMap<>();
            attributes.put("resourceKind", rows.get(0)[4]);
            attributes.put("identityKind", rows.get(0)[5]);
            attributes.put("declaringSources", sources.size());
            attributes.put("linkedArtifactIds", List.copyOf(linked));
            attributes.put("conflict", linked.size() > 1);
            desired.put("DECLARED_RESOURCE\u0000" + key, new Desired("DECLARED_RESOURCE", key, (String) rows.get(0)[1], attributes, members));
        });
    }

    // ── A3 ──────────────────────────────────────────────────────────────────────────────────────

    private void models(Map<String, Desired> desired) {
        Map<String, Desired> byKey = new TreeMap<>();
        Map<String, Set<String>> versions = new TreeMap<>();
        Map<String, Set<String>> providers = new TreeMap<>();
        jdbc.query("""
                SELECT id, provider, native_kind, name, attributes_json ->> 'modelPublisher', attributes_json ->> 'modelFormat',
                       attributes_json ->> 'modelName', attributes_json ->> 'modelVersion', artifact_type,
                       attributes_json ->> 'foundationModel'
                  FROM ai_security_artifacts
                 WHERE active AND (native_kind = 'AWS_BEDROCK_MODEL'
                       OR coalesce(attributes_json ->> 'modelName', '') <> ''
                       OR (artifact_type = 'AI_AGENT' AND coalesce(attributes_json ->> 'foundationModel', '') <> ''
                           AND coalesce(attributes_json ->> 'modelProvider', 'BEDROCK') = 'BEDROCK'))
                 ORDER BY id
                """, rs -> {
            boolean agent = "AI_AGENT".equals(rs.getString(9));
            AiArtifactGroupKeys.ModelKey model;
            if (agent) model = AiArtifactGroupKeys.bedrockModel(rs.getString(10));
            else if ("AWS_BEDROCK_MODEL".equals(rs.getString(3))) model = AiArtifactGroupKeys.bedrockModel(rs.getString(4));
            else model = AiArtifactGroupKeys.azureModel(rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8));
            if (model == null) return;
            Desired d = byKey.computeIfAbsent(model.key(), k -> new Desired("MODEL", k, k, new LinkedHashMap<>(), new TreeSet<>()));
            d.members().add("ARTIFACT|" + rs.getObject(1, UUID.class) + "|" + (agent ? "USED_BY" : "MEMBER"));
            if (!agent) {
                if (model.version() != null) versions.computeIfAbsent(model.key(), k -> new TreeSet<>()).add(model.version());
                providers.computeIfAbsent(model.key(), k -> new TreeSet<>()).add(rs.getString(2));
            }
        });
        byKey.forEach((key, d) -> {
            long deployments = d.members().stream().filter(m -> m.endsWith("|MEMBER")).count();
            if (deployments == 0) return; // an agent's model with no discovered deployment is not a roll-up of anything
            d.attributes().put("modelProvider", key.substring(0, key.indexOf('/')));
            d.attributes().put("model", key.substring(key.indexOf('/') + 1));
            d.attributes().put("versions", List.copyOf(versions.getOrDefault(key, Set.of())));
            d.attributes().put("cloudProviders", List.copyOf(providers.getOrDefault(key, Set.of())));
            d.attributes().put("deployments", deployments);
            d.attributes().put("agents", d.members().size() - deployments);
            desired.put("MODEL\u0000" + key, d);
        });
    }

    // ── Reads ───────────────────────────────────────────────────────────────────────────────────

    public List<Group> list(String kind) {
        String value = kind == null || kind.isBlank() ? null : kind.trim().toUpperCase(Locale.ROOT);
        return jdbc.query("""
                SELECT g.id, g.group_kind, g.group_key, g.display_name, g.attributes_json::text,
                       count(m.member_id) FILTER (WHERE m.member_role = 'MEMBER'),
                       count(m.member_id) FILTER (WHERE m.member_role = 'USED_BY'), g.updated_at
                  FROM ai_artifact_group g LEFT JOIN ai_artifact_group_member m ON m.group_id = g.id
                 WHERE ?::text IS NULL OR g.group_kind = ?
                 GROUP BY g.id
                 ORDER BY g.group_kind, count(m.member_id) DESC, g.display_name, g.id
                """, (rs, i) -> new Group(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
                map(rs.getString(5)), rs.getInt(6), rs.getInt(7), rs.getTimestamp(8).toInstant()), value, value);
    }

    public GroupDetail detail(UUID id) {
        List<Group> groups = list(null).stream().filter(g -> g.id().equals(id)).toList();
        if (groups.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "AI artifact group not found.");
        List<GroupMember> members = jdbc.query("""
                SELECT m.member_kind, m.member_id, m.member_role,
                       coalesce(a.name, d.name), a.provider, coalesce(a.native_kind, d.resource_kind),
                       coalesce(a.attributes_json, jsonb_build_object('identityValue', d.identity_value,
                           'deploymentState', d.deployment_state, 'sourceId', d.source_id))::text
                  FROM ai_artifact_group_member m
                  LEFT JOIN ai_security_artifacts a ON m.member_kind = 'ARTIFACT' AND a.id = m.member_id
                  LEFT JOIN ai_bom_declared_resources d ON m.member_kind = 'DECLARED_RESOURCE' AND d.id = m.member_id
                 WHERE m.group_id = ?
                 ORDER BY m.member_role, coalesce(a.name, d.name), m.member_id
                """, (rs, i) -> new GroupMember(rs.getString(1), rs.getObject(2, UUID.class), rs.getString(3), rs.getString(4),
                rs.getString(5), rs.getString(6), map(rs.getString(7))), id);
        return new GroupDetail(groups.get(0), members);
    }

    private String json(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private String normalizeJson(String raw) {
        return raw == null ? "{}" : json(map(raw));
    }

    private Map<String, Object> map(String json) {
        if (json == null) return Map.of();
        try {
            return objectMapper.readValue(json, new TypeReference<TreeMap<String, Object>>() { });
        } catch (Exception e) {
            return Map.of();
        }
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
