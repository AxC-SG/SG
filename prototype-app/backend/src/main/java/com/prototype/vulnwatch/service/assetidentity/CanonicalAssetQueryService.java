package com.prototype.vulnwatch.service.assetidentity;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Reads of the canonical asset layer (asset dedup requirements §11.1). Writes nothing. Runs in the caller's tenant
 * context; RLS keeps every read inside the tenant.
 *
 * <p>Source classes for coverage gaps come from the members themselves: CMDB/inventory (a {@code ci:} identifier),
 * cloud (a cloud provider) and patch (a patch-tool device identity).
 */
@Service
@Transactional(readOnly = true)
public class CanonicalAssetQueryService {

    public static final int MAX_PAGE_SIZE = 200;

    /** {@code primaryAssetId} is the oldest member: the source asset whose detail page represents the canonical asset. */
    public record CanonicalAssetSummary(UUID id, String assetType, String displayName, String status, int memberCount,
                                        List<String> sources, boolean inCmdb, boolean inCloud, boolean inPatchTool,
                                        List<String> gaps, Instant createdAt, Instant updatedAt, UUID primaryAssetId) {
    }

    public record Page<T>(List<T> items, int page, int size, long total) {
    }

    public record Member(UUID assetId, String name, String identifier, String state, String sourceSystem, String cloudProvider,
                         String cloudInstanceId, String serialNumber, String fqdn, String shortHostname, String environment,
                         String businessCriticality, String linkedBy, Instant linkedAt) {
    }

    public record LinkEdge(UUID leftAssetId, UUID rightAssetId, String rule, Map<String, Object> matchedValues, boolean pinned,
                           String actor, Instant createdAt) {
    }

    public record MergedAttributes(String state, String environment, String businessCriticality, String cloudProvider) {
    }

    public record CanonicalAssetDetail(CanonicalAssetSummary summary, UUID mergedIntoId, MergedAttributes attributes,
                                       List<Member> members, List<LinkEdge> edges) {
    }

    public record LinkEvent(UUID id, String eventType, UUID canonicalAssetId, UUID assetId, Map<String, Object> payload,
                            String actor, Instant occurredAt) {
    }

    public record ReviewItem(UUID id, String kind, String status, List<UUID> assetIds, Map<String, Object> evidence,
                             String resolution, String resolvedBy, Instant resolvedAt, Instant createdAt, Instant lastSeenAt,
                             List<ReviewAsset> assets) {
    }

    /** One asset of a review item, with the signals a reviewer compares side by side (§11.2). */
    public record ReviewAsset(UUID assetId, String name, String identifier, String assetType, String sourceSystem,
                              String cloudInstanceId, String cmdbObjectId, String serialNumber, String biosUuid, String fqdn,
                              String shortHostname, List<String> macAddresses, List<String> privateIps, UUID canonicalAssetId) {
    }

    public record CoverageGaps(long canonicalAssets, long missingCmdb, long missingPatchTool, Page<CanonicalAssetSummary> assets) {
    }

    private static final String SUMMARY_SELECT = """
            WITH summary AS (
                SELECT c.id, c.asset_type, c.display_name, c.status, c.created_at, c.updated_at,
                       count(m.asset_id) AS member_count,
                       coalesce(array_agg(DISTINCT o.source_system) FILTER (WHERE o.source_system IS NOT NULL), '{}') AS sources,
                       coalesce(bool_or(a.identifier LIKE 'ci:%'), false) AS in_cmdb,
                       coalesce(bool_or(a.cloud_provider IS NOT NULL), false) AS in_cloud,
                       coalesce(bool_or(EXISTS (SELECT 1 FROM device_identities d WHERE d.asset_id = a.id)), false) AS in_patch,
                       (array_agg(a.id ORDER BY a.created_at, a.id) FILTER (WHERE a.id IS NOT NULL))[1] AS primary_asset_id
                  FROM canonical_asset c
                  LEFT JOIN canonical_asset_member m ON m.canonical_asset_id = c.id
                  LEFT JOIN assets a ON a.id = m.asset_id
                  LEFT JOIN asset_identity_observation o ON o.asset_id = m.asset_id
                 GROUP BY c.id
            )
            """;

    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    public CanonicalAssetQueryService(JdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    /** Canonical assets. {@code status} defaults to ACTIVE; {@code source} matches a member's source system. */
    public Page<CanonicalAssetSummary> list(String assetType, String source, String status, Boolean hasGap, Integer minMembers,
                                            int page, int size) {
        int pageSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        int pageNumber = Math.max(0, page);
        String where = """
                 WHERE status = ?
                   AND (?::text IS NULL OR asset_type = ?)
                   AND (?::text IS NULL OR ? = ANY(sources))
                   AND (?::boolean IS NULL OR (NOT in_cmdb OR NOT in_patch) = ?)
                   AND member_count >= ?
                """;
        String statusValue = status == null || status.isBlank() ? "ACTIVE" : status.trim().toUpperCase(java.util.Locale.ROOT);
        String type = assetType == null || assetType.isBlank() ? null : assetType.trim().toUpperCase(java.util.Locale.ROOT);
        String src = source == null || source.isBlank() ? null : source.trim().toLowerCase(java.util.Locale.ROOT);
        int min = minMembers == null ? 0 : minMembers;
        Object[] args = {statusValue, type, type, src, src, hasGap, hasGap, min};
        Long total = jdbc.queryForObject(SUMMARY_SELECT + "SELECT count(*) FROM summary" + where, Long.class, args);
        List<Object> pageArgs = new ArrayList<>(java.util.Arrays.asList(args));
        pageArgs.add(pageSize);
        pageArgs.add((long) pageNumber * pageSize);
        List<CanonicalAssetSummary> items = jdbc.query(SUMMARY_SELECT + "SELECT * FROM summary" + where
                        + " ORDER BY member_count DESC, display_name, id LIMIT ? OFFSET ?",
                (rs, i) -> summary(rs), pageArgs.toArray());
        return new Page<>(items, pageNumber, pageSize, total == null ? 0 : total);
    }

    public CanonicalAssetDetail detail(UUID id) {
        List<CanonicalAssetSummary> summaries = jdbc.query(SUMMARY_SELECT + "SELECT * FROM summary WHERE id = ?",
                (rs, i) -> summary(rs), id);
        if (summaries.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Canonical asset not found.");
        UUID mergedInto = jdbc.queryForObject("SELECT merged_into_id FROM canonical_asset WHERE id = ?", UUID.class, id);
        List<Member> members = jdbc.query("""
                SELECT a.id, a.name, a.identifier, a.state, o.source_system, a.cloud_provider, o.cloud_instance_id,
                       o.serial_number, o.fqdn, o.short_hostname, a.environment, a.business_criticality, m.linked_by, m.linked_at
                  FROM canonical_asset_member m
                  JOIN assets a ON a.id = m.asset_id
                  LEFT JOIN asset_identity_observation o ON o.asset_id = m.asset_id
                 WHERE m.canonical_asset_id = ?
                 ORDER BY a.created_at, a.id
                """, (rs, i) -> new Member(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
                rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9), rs.getString(10),
                rs.getString(11), rs.getString(12), rs.getString(13), instant(rs, 14)), id);
        List<LinkEdge> edges = jdbc.query("""
                SELECT e.left_asset_id, e.right_asset_id, e.rule, e.matched_values::text, e.pinned, e.actor, e.created_at
                  FROM asset_link_edge e
                  JOIN canonical_asset_member l ON l.asset_id = e.left_asset_id AND l.canonical_asset_id = ?
                  JOIN canonical_asset_member r ON r.asset_id = e.right_asset_id AND r.canonical_asset_id = ?
                 ORDER BY e.rule, e.left_asset_id, e.right_asset_id
                """, (rs, i) -> new LinkEdge(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3),
                map(rs.getString(4)), rs.getBoolean(5), rs.getString(6), instant(rs, 7)), id, id);
        return new CanonicalAssetDetail(summaries.get(0), mergedInto, merged(members), members, edges);
    }

    /** The canonical asset a source asset belongs to. */
    public CanonicalAssetDetail byAsset(UUID assetId) {
        List<UUID> rows = jdbc.queryForList("SELECT canonical_asset_id FROM canonical_asset_member WHERE asset_id = ?", UUID.class, assetId);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "The asset is not linked yet.");
        return detail(rows.get(0));
    }

    public List<LinkEvent> linkHistory(UUID id) {
        if (jdbc.queryForList("SELECT id FROM canonical_asset WHERE id = ?", UUID.class, id).isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Canonical asset not found.");
        }
        return jdbc.query("""
                SELECT id, event_type, canonical_asset_id, asset_id, payload::text, actor, occurred_at
                  FROM asset_link_event
                 WHERE canonical_asset_id = ? OR payload ->> 'into' = ? OR payload ->> 'from' = ?
                    OR asset_id IN (SELECT asset_id FROM canonical_asset_member WHERE canonical_asset_id = ?)
                 ORDER BY occurred_at DESC, id
                 LIMIT 200
                """, (rs, i) -> new LinkEvent(rs.getObject(1, UUID.class), rs.getString(2), rs.getObject(3, UUID.class),
                rs.getObject(4, UUID.class), map(rs.getString(5)), rs.getString(6), instant(rs, 7)),
                id, id.toString(), id.toString(), id);
    }

    public Page<ReviewItem> reviewItems(String status, int page, int size) {
        int pageSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        int pageNumber = Math.max(0, page);
        String statusValue = status == null || status.isBlank() ? "OPEN" : status.trim().toUpperCase(java.util.Locale.ROOT);
        Long total = jdbc.queryForObject("SELECT count(*) FROM asset_link_review_item WHERE status = ?", Long.class, statusValue);
        List<ReviewItem> items = jdbc.query("""
                SELECT id, kind, status, asset_ids, evidence::text, resolution, resolved_by, resolved_at, created_at, last_seen_at
                  FROM asset_link_review_item WHERE status = ?
                 ORDER BY last_seen_at DESC, id LIMIT ? OFFSET ?
                """, (rs, i) -> new ReviewItem(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), uuids(rs.getArray(4)),
                map(rs.getString(5)), rs.getString(6), rs.getString(7), instant(rs, 8), instant(rs, 9), instant(rs, 10), List.of()),
                statusValue, pageSize, (long) pageNumber * pageSize);
        Map<UUID, ReviewAsset> assets = reviewAssets(items.stream().flatMap(item -> item.assetIds().stream()).distinct().toList());
        List<ReviewItem> withAssets = items.stream().map(item -> new ReviewItem(item.id(), item.kind(), item.status(), item.assetIds(),
                item.evidence(), item.resolution(), item.resolvedBy(), item.resolvedAt(), item.createdAt(), item.lastSeenAt(),
                item.assetIds().stream().map(assets::get).filter(java.util.Objects::nonNull).toList())).toList();
        return new Page<>(withAssets, pageNumber, pageSize, total == null ? 0 : total);
    }

    private Map<UUID, ReviewAsset> reviewAssets(List<UUID> ids) {
        Map<UUID, ReviewAsset> out = new java.util.HashMap<>();
        if (ids.isEmpty()) return out;
        jdbc.query("""
                SELECT a.id, a.name, a.identifier, a.type, o.source_system, o.cloud_instance_id, o.cmdb_object_id, o.serial_number,
                       o.bios_uuid, o.fqdn, o.short_hostname, o.mac_addresses, ARRAY(SELECT host(ip) FROM unnest(o.private_ips) ip),
                       m.canonical_asset_id
                  FROM assets a
                  LEFT JOIN asset_identity_observation o ON o.asset_id = a.id
                  LEFT JOIN canonical_asset_member m ON m.asset_id = a.id
                 WHERE a.id = ANY (?)
                """, rs -> {
            out.put(rs.getObject(1, UUID.class), new ReviewAsset(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                    rs.getString(4), rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9),
                    rs.getString(10), rs.getString(11), strings(rs.getArray(12)), strings(rs.getArray(13)),
                    rs.getObject(14, UUID.class)));
        }, (Object) ids.toArray(UUID[]::new));
        return out;
    }

    private static List<String> strings(Array array) throws SQLException {
        if (array == null) return List.of();
        Object[] values = (Object[]) array.getArray();
        List<String> out = new ArrayList<>(values.length);
        for (Object value : values) if (value != null) out.add(value.toString());
        return out;
    }

    public CoverageGaps coverageGaps(int page, int size) {
        Map<String, Object> totals = jdbc.queryForMap(SUMMARY_SELECT + """
                SELECT count(*) AS canonical, count(*) FILTER (WHERE NOT in_cmdb) AS missing_cmdb,
                       count(*) FILTER (WHERE NOT in_patch) AS missing_patch
                  FROM summary WHERE status = 'ACTIVE' AND asset_type = 'HOST'
                """);
        return new CoverageGaps(((Number) totals.get("canonical")).longValue(), ((Number) totals.get("missing_cmdb")).longValue(),
                ((Number) totals.get("missing_patch")).longValue(), list("HOST", null, "ACTIVE", true, null, page, size));
    }

    private CanonicalAssetSummary summary(ResultSet rs) throws SQLException {
        boolean inCmdb = rs.getBoolean("in_cmdb");
        boolean inCloud = rs.getBoolean("in_cloud");
        boolean inPatch = rs.getBoolean("in_patch");
        List<String> gaps = new ArrayList<>();
        if (!inCmdb) gaps.add("MISSING_CMDB");
        if (!inPatch) gaps.add("MISSING_PATCH_TOOL");
        Array sources = rs.getArray("sources");
        List<String> sourceList = sources == null ? List.of() : List.of((String[]) sources.getArray());
        return new CanonicalAssetSummary(rs.getObject("id", UUID.class), rs.getString("asset_type"), rs.getString("display_name"),
                rs.getString("status"), rs.getInt("member_count"), sourceList.stream().sorted().toList(), inCmdb, inCloud, inPatch,
                gaps, instant(rs, "created_at"), instant(rs, "updated_at"), rs.getObject("primary_asset_id", UUID.class));
    }

    /** §10.4: state ACTIVE if any member is; environment and criticality from the CMDB member, then the cloud member. */
    static MergedAttributes merged(List<Member> members) {
        String state = members.stream().anyMatch(m -> "ACTIVE".equals(m.state())) ? "ACTIVE"
                : members.isEmpty() ? null : "INACTIVE";
        Member cmdb = members.stream().filter(m -> m.identifier() != null && m.identifier().startsWith("ci:") && m.cloudProvider() == null)
                .findFirst().orElse(null);
        Member cloud = members.stream().filter(m -> m.cloudProvider() != null).findFirst().orElse(null);
        String environment = firstNonNull(cmdb == null ? null : cmdb.environment(), cloud == null ? null : cloud.environment());
        String criticality = firstNonNull(cmdb == null ? null : cmdb.businessCriticality(), cloud == null ? null : cloud.businessCriticality());
        return new MergedAttributes(state, environment, criticality, cloud == null ? null : cloud.cloudProvider());
    }

    private static String firstNonNull(String a, String b) {
        return a != null ? a : b;
    }

    private Map<String, Object> map(String json) {
        if (json == null) return Map.of();
        try {
            return objectMapper.readValue(json, new TypeReference<Map<String, Object>>() { });
        } catch (Exception e) {
            return Map.of();
        }
    }

    private static List<UUID> uuids(Array array) throws SQLException {
        return array == null ? List.of() : List.of((UUID[]) array.getArray());
    }

    private static Instant instant(ResultSet rs, int column) throws SQLException {
        java.sql.Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        java.sql.Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}
