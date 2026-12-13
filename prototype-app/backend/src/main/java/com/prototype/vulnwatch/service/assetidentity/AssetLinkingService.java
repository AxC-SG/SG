package com.prototype.vulnwatch.service.assetidentity;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Assignment;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Canonical;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Edge;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Limits;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Node;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Pair;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Plan;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Review;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * The only writer of the canonical asset tables (asset dedup requirements §10.2): {@code canonical_asset},
 * {@code canonical_asset_member}, {@code asset_link_edge}, {@code asset_link_block}, {@code asset_link_review_item},
 * {@code asset_link_event} and {@code asset_linking_setting}.
 *
 * <p>Every method runs in the caller's tenant context and transaction; each takes a per-tenant advisory lock so the
 * scheduled evaluation and an admin's manual change never interleave.
 */
@Service
public class AssetLinkingService {

    public static final String SYSTEM_ACTOR = "system";
    private static final int DERIVE_BATCH = 5_000;
    private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(AssetLinkingService.class);
    /** Asset types the layer links (§6); CLOUD_RESOURCE is normalized only. */
    static final List<String> LINKED_TYPES = List.of("HOST", "CONTAINER_IMAGE", "APPLICATION");

    /** What one evaluation changed. */
    public record Summary(int sourceAssets, int canonicalAssets, int linkedGroups, int created, int merged, int moved,
                          int retired, int reviewsOpen, boolean paused) {
        public double duplicateRatio() {
            return sourceAssets == 0 ? 0.0 : 1.0 - ((double) canonicalAssets / sourceAssets);
        }

        /** Whether the evaluation changed any membership. */
        public boolean changed() {
            return created > 0 || merged > 0 || moved > 0 || retired > 0;
        }
    }

    public enum Action { LINK, UNLINK, RESOLVE }

    public enum Resolution { LINK, KEEP_SEPARATE }

    private final JdbcTemplate jdbc;
    private final AssetIdentityObservationService observations;
    private final ObjectMapper objectMapper;
    private final Limits limits;
    private final AssetLinkPlanner.Rules rules;
    private final AssetLinkingMetrics metrics;
    private final double ratioAlertThreshold;

    public AssetLinkingService(JdbcTemplate jdbc, AssetIdentityObservationService observations, ObjectMapper objectMapper,
                               AssetLinkingMetrics metrics,
                               @Value("${app.asset-linking.max-key-assets:50}") int maxKeyAssets,
                               @Value("${app.asset-linking.max-group-size:20}") int maxGroupSize,
                               @Value("${app.asset-linking.medium-key-rules:true}") boolean mediumKeyRules,
                               @Value("${app.asset-linking.ratio-alert-threshold:0.2}") double ratioAlertThreshold) {
        this.jdbc = jdbc;
        this.observations = observations;
        this.objectMapper = objectMapper;
        this.metrics = metrics;
        this.limits = new Limits(maxKeyAssets, maxGroupSize);
        this.rules = new AssetLinkPlanner.Rules(mediumKeyRules);
        this.ratioAlertThreshold = ratioAlertThreshold;
    }

    // ── Evaluation ────────────────────────────────────────────────────────────────────────────────

    /**
     * A full, deterministic evaluation of the tenant's hosts (§8.6). When automatic linking is paused, the rule edges
     * stored by the last evaluation are reused, so existing links stay and manual decisions still apply.
     */
    @Transactional
    public Summary reconcile(String actor) {
        lock();
        while (observations.deriveFromAssets(DERIVE_BATCH) == DERIVE_BATCH) {
            // Hosts without an observation get one before they are grouped.
        }
        observations.mergePatchDeviceSignals(DERIVE_BATCH);
        boolean paused = isPaused();
        Exclusions exclusions = loadExclusions();
        List<Node> hostNodes = loadNodes(exclusions);
        Map<UUID, String> assetTypes = new HashMap<>();
        hostNodes.forEach(n -> assetTypes.put(n.assetId(), "HOST"));
        Map<UUID, String> imageKeys = new HashMap<>();
        Map<UUID, String> repoKeys = new HashMap<>();
        List<Node> artifactNodes = loadArtifactNodes(assetTypes, imageKeys, repoKeys);
        List<Node> nodes = new ArrayList<>(hostNodes);
        nodes.addAll(artifactNodes);
        Map<UUID, Instant> assetCreatedAt = new HashMap<>();
        nodes.forEach(n -> assetCreatedAt.put(n.assetId(), n.createdAt()));
        Set<Pair> blocked = loadPairs("SELECT left_asset_id, right_asset_id FROM asset_link_block");
        Set<Pair> pinned = loadPairs("SELECT left_asset_id, right_asset_id FROM asset_link_edge WHERE pinned");
        List<Review> reviews = new ArrayList<>();
        List<Edge> ruleEdges;
        if (paused) {
            ruleEdges = loadStoredRuleEdges();
        } else {
            ruleEdges = new ArrayList<>(AssetLinkPlanner.ruleEdges(hostNodes, limits, reviews, rules));
            ruleEdges.addAll(AssetLinkPlanner.artifactEdges(artifactNodes, imageKeys, AssetLinkPlanner.I1, "imageDigest", limits, reviews));
            ruleEdges.addAll(AssetLinkPlanner.artifactEdges(artifactNodes, repoKeys, AssetLinkPlanner.R1, "repositoryKey", limits, reviews));
        }
        Plan plan = AssetLinkPlanner.plan(nodes, ruleEdges, pinned, blocked, limits, reviews);
        if (!paused && rules.mediumKeys()) {
            reviews.addAll(AssetLinkPlanner.suggestions(hostNodes, plan.groups(), blocked, limits));
        }

        Map<UUID, UUID> current = new HashMap<>();
        Map<UUID, String> currentLinkedBy = new HashMap<>();
        jdbc.query("SELECT asset_id, canonical_asset_id, linked_by FROM canonical_asset_member", rs -> {
            current.put(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class));
            currentLinkedBy.put(rs.getObject(1, UUID.class), rs.getString(3));
        });
        Map<UUID, Canonical> canonicals = new HashMap<>();
        Map<UUID, String> currentNames = new HashMap<>();
        jdbc.query("SELECT id, created_at, display_name FROM canonical_asset WHERE status = 'ACTIVE'", rs -> {
            canonicals.put(rs.getObject(1, UUID.class), new Canonical(rs.getObject(1, UUID.class), rs.getTimestamp(2).toInstant()));
            currentNames.put(rs.getObject(1, UUID.class), rs.getString(3));
        });
        current.values().removeIf(c -> !canonicals.containsKey(c));

        List<Assignment> assignments = AssetLinkPlanner.assign(plan.groups(), current, canonicals, assetCreatedAt, plan.pinnedPairs());
        Counts counts = apply(assignments, current, currentLinkedBy, canonicals, currentNames, assetTypes, actor);
        writeEdges(plan.edges());
        int open = writeReviews(paused ? List.of() : reviews, paused);
        int linkedGroups = (int) plan.groups().stream().filter(g -> g.size() > 1).count();
        Summary summary = new Summary(nodes.size(), assignments.size(), linkedGroups, counts.created, counts.merged, counts.moved,
                counts.retired, open, paused);
        recordStats(summary, plan.edges());
        return summary;
    }

    /**
     * Stores the totals and alerts when the duplicate ratio moved by more than the threshold since the last evaluation
     * (§12.3): a sudden change usually means a bad key or a connector change.
     */
    private void recordStats(Summary summary, List<Edge> edges) {
        UUID tenantId = currentTenantId();
        List<Double> previous = jdbc.queryForList("SELECT duplicate_ratio::float8 FROM asset_linking_stats", Double.class);
        double ratio = summary.duplicateRatio();
        if (!previous.isEmpty() && ratioChanged(previous.get(0), ratio, ratioAlertThreshold)) {
            LOG.warn("asset_linking_duplicate_ratio_alert tenant={} previous_ratio={} duplicate_ratio={} source_assets={} canonical_assets={}",
                    tenantId, String.format(java.util.Locale.ROOT, "%.4f", previous.get(0)),
                    String.format(java.util.Locale.ROOT, "%.4f", ratio), summary.sourceAssets(), summary.canonicalAssets());
            metrics.recordRatioAlert(tenantId);
        }
        jdbc.update("""
                INSERT INTO asset_linking_stats (source_assets, canonical_assets, duplicate_ratio, evaluated_at)
                VALUES (?, ?, ?, now())
                ON CONFLICT (tenant_id) DO UPDATE SET source_assets = excluded.source_assets,
                       canonical_assets = excluded.canonical_assets, duplicate_ratio = excluded.duplicate_ratio,
                       evaluated_at = excluded.evaluated_at
                """, summary.sourceAssets(), summary.canonicalAssets(), java.math.BigDecimal.valueOf(ratio).setScale(4,
                java.math.RoundingMode.HALF_UP));
        Map<String, Integer> edgesByRule = new TreeMap<>();
        edges.forEach(e -> edgesByRule.merge(e.rule(), 1, Integer::sum));
        Map<String, Integer> reviewsByKind = new TreeMap<>();
        jdbc.query("SELECT kind, count(*) FROM asset_link_review_item WHERE status = 'OPEN' GROUP BY kind",
                rs -> { reviewsByKind.put(rs.getString(1), rs.getInt(2)); });
        metrics.recordEvaluation(tenantId, summary, edgesByRule, reviewsByKind);
    }

    /** True when the ratio moved by more than {@code threshold} of its previous value (or by that much from zero). */
    static boolean ratioChanged(double previous, double current, double threshold) {
        if (previous <= 0.0) return current >= threshold;
        return Math.abs(current - previous) / previous > threshold;
    }

    private UUID currentTenantId() {
        String value = jdbc.queryForObject("SELECT current_setting('app.current_tenant_id', true)", String.class);
        try {
            return value == null || value.isBlank() ? null : UUID.fromString(value);
        } catch (IllegalArgumentException notATenant) {
            return null;
        }
    }

    private record Counts(int created, int merged, int moved, int retired) {
    }

    /** Writes only what changed, so a steady-state evaluation issues no member or canonical-asset statements. */
    private Counts apply(List<Assignment> assignments, Map<UUID, UUID> current, Map<UUID, String> currentLinkedBy,
                         Map<UUID, Canonical> canonicals, Map<UUID, String> currentNames, Map<UUID, String> assetTypes,
                         String actor) {
        int created = 0;
        int merged = 0;
        int moved = 0;
        Set<UUID> survivors = new HashSet<>();
        Map<UUID, Set<UUID>> destinationsOf = new HashMap<>();
        Map<UUID, String> displayNames = displayNames();
        for (Assignment assignment : assignments) {
            UUID canonical = assignment.canonicalId();
            String displayName = displayName(assignment.members(), displayNames);
            if (canonical == null) {
                canonical = UUID.randomUUID();
                String type = assetTypes.getOrDefault(assignment.members().iterator().next(), "HOST");
                jdbc.update("INSERT INTO canonical_asset (id, asset_type, display_name) VALUES (?, ?, ?)", canonical, type, displayName);
                created++;
                if (assignment.members().size() > 1) {
                    event("CREATED", canonical, null, Map.of("members", List.copyOf(assignment.members())), actor);
                }
            } else if (!displayName.equals(currentNames.get(canonical))) {
                jdbc.update("UPDATE canonical_asset SET display_name = ?, updated_at = now() WHERE id = ?", displayName, canonical);
            }
            survivors.add(canonical);
            for (UUID loser : assignment.mergedFrom()) {
                jdbc.update("""
                        UPDATE canonical_asset SET status = 'MERGED_INTO', merged_into_id = ?, updated_at = now() WHERE id = ?
                        """, canonical, loser);
                event("MERGED", loser, null, Map.of("into", canonical), actor);
                merged++;
            }
            String linkedBy = assignment.manual() ? "MANUAL" : "RULE";
            for (UUID asset : assignment.members()) {
                UUID previous = current.get(asset);
                if (previous != null) destinationsOf.computeIfAbsent(previous, k -> new TreeSet<>()).add(canonical);
                if (canonical.equals(previous) && linkedBy.equals(currentLinkedBy.get(asset))) continue;
                int changed = jdbc.update("""
                        INSERT INTO canonical_asset_member (asset_id, canonical_asset_id, linked_by) VALUES (?, ?, ?)
                        ON CONFLICT (asset_id) DO UPDATE SET canonical_asset_id = excluded.canonical_asset_id,
                               linked_by = excluded.linked_by,
                               linked_at = CASE WHEN canonical_asset_member.canonical_asset_id = excluded.canonical_asset_id
                                                THEN canonical_asset_member.linked_at ELSE now() END
                         WHERE canonical_asset_member.canonical_asset_id IS DISTINCT FROM excluded.canonical_asset_id
                            OR canonical_asset_member.linked_by IS DISTINCT FROM excluded.linked_by
                        """, asset, canonical, linkedBy);
                if (changed > 0 && !canonical.equals(previous) && (previous != null || assignment.members().size() > 1)) {
                    Map<String, Object> payload = new LinkedHashMap<>();
                    payload.put("linkedBy", linkedBy);
                    if (previous != null) payload.put("from", previous);
                    event("LINKED", canonical, asset, payload, actor);
                    moved++;
                }
            }
        }
        destinationsOf.forEach((previous, destinations) -> {
            if (destinations.size() > 1) event("SPLIT", previous, null, Map.of("into", List.copyOf(destinations)), actor);
        });
        int retired = 0;
        for (UUID canonical : new TreeSet<>(canonicals.keySet())) {
            if (survivors.contains(canonical)) continue;
            Integer stillActive = jdbc.queryForObject("SELECT count(*) FROM canonical_asset WHERE id = ? AND status = 'ACTIVE'",
                    Integer.class, canonical);
            if (stillActive != null && stillActive > 0) {
                jdbc.update("UPDATE canonical_asset SET status = 'RETIRED', updated_at = now() WHERE id = ?", canonical);
                event("RETIRED", canonical, null, Map.of(), actor);
                retired++;
            }
        }
        return new Counts(created, merged, moved, retired);
    }

    private void writeEdges(List<Edge> edges) {
        Map<String, Edge> wanted = new TreeMap<>();
        edges.forEach(e -> wanted.put(e.pair().left() + "|" + e.pair().right() + "|" + e.rule(), e));
        Set<String> existing = new HashSet<>();
        List<UUID> stale = new ArrayList<>();
        jdbc.query("SELECT id, left_asset_id, right_asset_id, rule FROM asset_link_edge WHERE NOT pinned", rs -> {
            String key = rs.getObject(2, UUID.class) + "|" + rs.getObject(3, UUID.class) + "|" + rs.getString(4);
            if (wanted.containsKey(key)) existing.add(key);
            else stale.add(rs.getObject(1, UUID.class));
        });
        for (UUID id : stale) jdbc.update("DELETE FROM asset_link_edge WHERE id = ?", id);
        wanted.forEach((key, edge) -> {
            if (existing.contains(key)) return;
            jdbc.update("""
                    INSERT INTO asset_link_edge (id, left_asset_id, right_asset_id, rule, matched_values, pinned)
                    VALUES (?, ?, ?, ?, ?::jsonb, false)
                    """, UUID.randomUUID(), edge.pair().left(), edge.pair().right(), edge.rule(), json(edge.matchedValues()));
        });
    }

    private int writeReviews(List<Review> reviews, boolean paused) {
        Set<String> seen = new HashSet<>();
        for (Review review : reviews) {
            if (!seen.add(review.itemKey())) continue;
            int updated = jdbc.update("""
                    UPDATE asset_link_review_item SET last_seen_at = now(), evidence = ?::jsonb, asset_ids = ?::uuid[]
                     WHERE item_key = ? AND status = 'OPEN'
                    """, json(review.evidence()), uuidArray(review.assetIds()), review.itemKey());
            if (updated == 0) {
                jdbc.update("""
                        INSERT INTO asset_link_review_item (id, kind, item_key, asset_ids, evidence)
                        VALUES (?, ?, ?, ?::uuid[], ?::jsonb)
                        """, UUID.randomUUID(), review.kind(), review.itemKey(), uuidArray(review.assetIds()), json(review.evidence()));
            }
        }
        if (!paused) {
            // An open item the evaluation no longer produces (the data changed) is obsolete, not resolved.
            List<String> open = jdbc.queryForList("SELECT item_key FROM asset_link_review_item WHERE status = 'OPEN'", String.class);
            for (String key : open) {
                if (!seen.contains(key)) {
                    jdbc.update("UPDATE asset_link_review_item SET status = 'OBSOLETE' WHERE item_key = ? AND status = 'OPEN'", key);
                }
            }
        }
        Integer count = jdbc.queryForObject("SELECT count(*) FROM asset_link_review_item WHERE status = 'OPEN'", Integer.class);
        return count == null ? 0 : count;
    }

    // ── Manual decisions (§8.4) ───────────────────────────────────────────────────────────────────

    /** The impact of a manual change and the token that commits it, valid only while the affected groups are unchanged. */
    public record Preview(Action action, UUID canonicalAssetId, UUID assetId, UUID reviewItemId, Resolution resolution,
                          List<UUID> affectedCanonicalAssetIds, int membersBefore, int membersAfter, String previewToken) {
    }

    @Transactional
    public Preview preview(Action action, UUID canonicalId, UUID assetId, UUID reviewItemId, Resolution resolution) {
        return switch (action) {
            case LINK, UNLINK -> {
                requireActiveCanonical(canonicalId);
                UUID assetCanonical = requireMemberCanonical(assetId);
                List<UUID> target = members(canonicalId);
                if (action == Action.UNLINK && !canonicalId.equals(assetCanonical)) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "The asset is not a member of this canonical asset.");
                }
                if (action == Action.LINK && canonicalId.equals(assetCanonical)) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "The asset is already a member of this canonical asset.");
                }
                if (action == Action.LINK && !canonicalType(canonicalId).equals(canonicalType(assetCanonical))) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Only assets of the same type can be linked.");
                }
                List<UUID> affected = action == Action.LINK ? List.of(canonicalId, assetCanonical) : List.of(canonicalId);
                int after = action == Action.LINK ? target.size() + 1 : target.size() - 1;
                yield new Preview(action, canonicalId, assetId, null, null, affected, target.size(), after,
                        token(action, canonicalId, assetId, null, resolution, affected));
            }
            case RESOLVE -> {
                ReviewRow item = requireOpenReview(reviewItemId);
                if (resolution == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "resolution is required.");
                if (item.kind().equals("OVERSIZE") && resolution == Resolution.LINK) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "An oversize item can only be kept separate.");
                }
                List<UUID> affected = item.assetIds().stream().map(this::canonicalOf).filter(Objects::nonNull).distinct().sorted().toList();
                yield new Preview(action, null, null, reviewItemId, resolution, affected, item.assetIds().size(),
                        resolution == Resolution.LINK ? item.assetIds().size() : 1,
                        token(action, null, null, reviewItemId, resolution, affected));
            }
        };
    }

    /** Pins the asset to every member of the canonical asset and lifts any block between them (human decisions win). */
    @Transactional
    public Summary manualLink(UUID canonicalId, UUID assetId, String previewToken, String actor) {
        lock();
        requireToken(Action.LINK, canonicalId, assetId, null, null, previewToken);
        for (UUID member : members(canonicalId)) {
            pin(assetId, member, actor);
            unblock(assetId, member);
        }
        event("MANUAL_LINK", canonicalId, assetId, Map.of(), actor);
        metrics.recordDecision(currentTenantId(), "manual_link");
        return reconcile(actor);
    }

    /** Separates the asset from the canonical asset and records "never link" against each other member. */
    @Transactional
    public Summary manualUnlink(UUID canonicalId, UUID assetId, String reason, String previewToken, String actor) {
        lock();
        requireToken(Action.UNLINK, canonicalId, assetId, null, null, previewToken);
        for (UUID member : members(canonicalId)) {
            if (member.equals(assetId)) continue;
            unpin(assetId, member);
            block(assetId, member, reason, actor);
        }
        event("MANUAL_UNLINK", canonicalId, assetId, reason == null ? Map.of() : Map.of("reason", reason), actor);
        metrics.recordDecision(currentTenantId(), "manual_unlink");
        return reconcile(actor);
    }

    @Transactional
    public Summary resolveReview(UUID reviewItemId, Resolution resolution, String previewToken, String actor) {
        lock();
        requireToken(Action.RESOLVE, null, null, reviewItemId, resolution, previewToken);
        ReviewRow item = requireOpenReview(reviewItemId);
        List<UUID> ids = item.assetIds().stream().sorted().toList();
        if (resolution == Resolution.LINK) {
            for (UUID other : ids.subList(1, ids.size())) {
                pin(ids.get(0), other, actor);
            }
            for (int i = 0; i < ids.size(); i++) {
                for (int j = i + 1; j < ids.size(); j++) unblock(ids.get(i), ids.get(j));
            }
        } else if (!item.kind().equals("OVERSIZE")) {
            for (int i = 0; i < ids.size(); i++) {
                for (int j = i + 1; j < ids.size(); j++) block(ids.get(i), ids.get(j), "Review item kept separate", actor);
            }
        }
        jdbc.update("""
                UPDATE asset_link_review_item SET status = 'RESOLVED', resolution = ?, resolved_by = ?, resolved_at = now()
                 WHERE id = ?
                """, resolution.name(), actor, reviewItemId);
        event("REVIEW_RESOLVED", null, null, Map.of("reviewItemId", reviewItemId, "resolution", resolution.name(),
                "assetIds", ids), actor);
        metrics.recordDecision(currentTenantId(), resolution == Resolution.LINK ? "review_link" : "review_keep_separate");
        return reconcile(actor);
    }

    // ── Kill switch (§9.4) ───────────────────────────────────────────────────────────────────────

    public boolean isPaused() {
        List<Boolean> rows = jdbc.queryForList("SELECT auto_link_paused FROM asset_linking_setting", Boolean.class);
        return !rows.isEmpty() && Boolean.TRUE.equals(rows.get(0));
    }

    @Transactional
    public void setPaused(boolean paused, String actor) {
        jdbc.update("""
                INSERT INTO asset_linking_setting (auto_link_paused, updated_by) VALUES (?, ?)
                ON CONFLICT (tenant_id) DO UPDATE SET auto_link_paused = excluded.auto_link_paused,
                       updated_by = excluded.updated_by, updated_at = now()
                """, paused, actor);
    }

    // ── Reader switches (Phase 4, §10.3) ───────────────────────────────────────────────────────

    /** Switches one consumer between the per-source view and canonical assets for this tenant; audited. */
    @Transactional
    public void setReader(CanonicalReadService.Reader reader, boolean enabled, String actor) {
        jdbc.update("""
                INSERT INTO canonical_reader_setting (reader, enabled, updated_by) VALUES (?, ?, ?)
                ON CONFLICT (tenant_id, reader) DO UPDATE SET enabled = excluded.enabled, updated_by = excluded.updated_by,
                       updated_at = now()
                """, reader.name(), enabled, actor);
        event("READER_CHANGED", null, null, Map.of("reader", reader.name(), "enabled", enabled), actor);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────

    private void lock() {
        jdbc.queryForList("SELECT pg_advisory_xact_lock(hashtext('asset_linking:' || current_setting('app.current_tenant_id', true)))");
    }

    private List<Node> loadNodes(Exclusions exclusions) {
        return jdbc.query("""
                SELECT a.id, a.created_at, o.source_system, o.connector_instance_id, o.cloud_provider, o.cloud_instance_id,
                       o.cmdb_object_id, o.serial_number, o.bios_uuid, o.short_hostname, o.fqdn, o.mac_addresses,
                       ARRAY(SELECT host(ip) FROM unnest(o.private_ips) ip)
                  FROM asset_identity_observation o
                  JOIN assets a ON a.id = o.asset_id
                 WHERE a.type = 'HOST'
                 ORDER BY a.id
                """, (rs, i) -> {
            String shortName = rs.getString(10);
            String fqdn = rs.getString(11);
            boolean nameUsable = shortName != null && HostIdentityNormalizer.usableAsMatchKey(shortName)
                    && !exclusions.contains("HOSTNAME", shortName);
            boolean fqdnUsable = fqdn != null && fqdn.contains(".") && nameUsable && !exclusions.contains("HOSTNAME", fqdn);
            List<String> macs = new ArrayList<>();
            for (String mac : stringArray(rs.getArray(12))) if (!exclusions.contains("MAC", mac)) macs.add(mac);
            List<String> ips = new ArrayList<>();
            for (String ip : stringArray(rs.getArray(13))) if (!exclusions.contains("IP", ip)) ips.add(ip);
            String serial = rs.getString(8);
            String bios = rs.getString(9);
            return new Node(
                    rs.getObject(1, UUID.class),
                    rs.getTimestamp(2).toInstant(),
                    rs.getString(3) + (rs.getString(4) == null ? "" : "#" + rs.getString(4)),
                    rs.getString(5), rs.getString(6), rs.getString(7),
                    serial != null && exclusions.contains("SERIAL", serial) ? null : serial,
                    bios != null && exclusions.contains("BIOS_UUID", bios) ? null : bios,
                    nameUsable ? shortName : null, fqdnUsable ? fqdn : null, macs, ips);
        });
    }

    /** Image (I1) and repository (R1) assets, with their keys. Assets without a key stay singletons. */
    private List<Node> loadArtifactNodes(Map<UUID, String> assetTypes, Map<UUID, String> imageKeys, Map<UUID, String> repoKeys) {
        return jdbc.query("""
                SELECT id, created_at, type, identifier, name FROM assets
                 WHERE type IN ('CONTAINER_IMAGE', 'APPLICATION')
                 ORDER BY id
                """, (rs, i) -> {
            UUID id = rs.getObject(1, UUID.class);
            String type = rs.getString(3);
            assetTypes.put(id, type);
            if ("CONTAINER_IMAGE".equals(type)) {
                String digest = ArtifactIdentityKeys.imageDigest(rs.getString(4));
                if (digest == null) digest = ArtifactIdentityKeys.imageDigest(rs.getString(5));
                if (digest != null) imageKeys.put(id, digest);
            } else {
                String key = ArtifactIdentityKeys.repositoryKey(rs.getString(4));
                if (key != null) repoKeys.put(id, key);
            }
            return AssetLinkPlanner.artifactNode(id, rs.getTimestamp(2).toInstant());
        });
    }

    private static List<String> stringArray(java.sql.Array array) throws java.sql.SQLException {
        if (array == null) return List.of();
        Object[] values = (Object[]) array.getArray();
        List<String> out = new ArrayList<>(values.length);
        for (Object value : values) if (value != null) out.add(value.toString());
        return out;
    }

    // ── Tenant exclusion lists (§9.2, D-6) ───────────────────────────────────────────────────────

    /** Tenant additions to the platform lists, normalized the way observations store each kind. */
    record Exclusions(Map<String, Set<String>> byKind) {
        boolean contains(String kind, String value) {
            Set<String> values = byKind.get(kind);
            return values != null && value != null && values.contains(value.toLowerCase(java.util.Locale.ROOT));
        }
    }

    public record Exclusion(UUID id, String kind, String value, String reason, String createdBy, Instant createdAt) {
    }

    public static final Set<String> EXCLUSION_KINDS = Set.of("SERIAL", "BIOS_UUID", "MAC", "HOSTNAME", "IP");

    private Exclusions loadExclusions() {
        Map<String, Set<String>> byKind = new HashMap<>();
        jdbc.query("SELECT kind, value FROM asset_identity_exclusion",
                rs -> { byKind.computeIfAbsent(rs.getString(1), k -> new HashSet<>()).add(rs.getString(2)); });
        return new Exclusions(byKind);
    }

    public List<Exclusion> listExclusions() {
        return jdbc.query("SELECT id, kind, value, reason, created_by, created_at FROM asset_identity_exclusion ORDER BY kind, value",
                (rs, i) -> new Exclusion(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getTimestamp(6).toInstant()));
    }

    /**
     * Adds a tenant exclusion. The value is normalized as observations store it (MACs as 12 hex digits, everything
     * else lowercase); it takes effect at the next evaluation, which runs now.
     */
    @Transactional
    public Exclusion addExclusion(String kind, String value, String reason, String actor) {
        lock();
        String normalizedKind = kind == null ? "" : kind.trim().toUpperCase(java.util.Locale.ROOT);
        if (!EXCLUSION_KINDS.contains(normalizedKind)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "kind must be one of " + new TreeSet<>(EXCLUSION_KINDS) + ".");
        }
        String normalized = normalizeExclusion(normalizedKind, value);
        if (normalized == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "value is not a valid " + normalizedKind + ".");
        UUID id = UUID.randomUUID();
        int inserted = jdbc.update("""
                INSERT INTO asset_identity_exclusion (id, kind, value, reason, created_by) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (tenant_id, kind, value) DO NOTHING
                """, id, normalizedKind, normalized, truncate(reason, 500), actor);
        if (inserted == 0) throw new ResponseStatusException(HttpStatus.CONFLICT, "That value is already excluded.");
        event("EXCLUSION_ADDED", null, null, Map.of("kind", normalizedKind, "value", normalized), actor);
        reconcile(actor);
        return listExclusions().stream().filter(e -> e.id().equals(id)).findFirst().orElseThrow();
    }

    @Transactional
    public void removeExclusion(UUID id, String actor) {
        lock();
        List<Exclusion> rows = listExclusions().stream().filter(e -> e.id().equals(id)).toList();
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Exclusion not found.");
        jdbc.update("DELETE FROM asset_identity_exclusion WHERE id = ?", id);
        event("EXCLUSION_REMOVED", null, null, Map.of("kind", rows.get(0).kind(), "value", rows.get(0).value()), actor);
        reconcile(actor);
    }

    static String normalizeExclusion(String kind, String raw) {
        if (raw == null || raw.isBlank()) return null;
        String value = raw.trim().toLowerCase(java.util.Locale.ROOT);
        return switch (kind) {
            case "MAC" -> {
                String hex = value.replaceAll("[-:.]", "");
                yield hex.matches("[0-9a-f]{12}") ? hex : null;
            }
            case "IP" -> HostIdentityNormalizer.isIpAddress(value) ? value : null;
            case "HOSTNAME" -> {
                HostIdentityNormalizer.HostName name = HostIdentityNormalizer.parse(value);
                yield name.fqdn() != null && value.contains(".") ? name.fqdn() : name.shortHostname();
            }
            default -> value.length() > 255 ? null : value;
        };
    }

    private Set<Pair> loadPairs(String sql) {
        Set<Pair> pairs = new HashSet<>();
        jdbc.query(sql, rs -> { pairs.add(Pair.of(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class))); });
        return pairs;
    }

    private List<Edge> loadStoredRuleEdges() {
        return jdbc.query("SELECT left_asset_id, right_asset_id, rule FROM asset_link_edge WHERE NOT pinned",
                (rs, i) -> new Edge(Pair.of(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class)), rs.getString(3), Map.of()));
    }

    /** Candidate display names per asset, in the §10.4 order: short hostname, FQDN, then the asset name. */
    private Map<UUID, String> displayNames() {
        Map<UUID, String> names = new HashMap<>();
        jdbc.query("""
                SELECT a.id, o.short_hostname, o.fqdn, a.name
                  FROM assets a LEFT JOIN asset_identity_observation o ON o.asset_id = a.id
                 WHERE a.type IN ('HOST', 'CONTAINER_IMAGE', 'APPLICATION')
                """, rs -> {
            String shortName = rs.getString(2);
            String name = shortName != null && HostIdentityNormalizer.usableAsMatchKey(shortName) ? "1" + shortName
                    : rs.getString(3) != null ? "2" + rs.getString(3) : "3" + rs.getString(4);
            names.put(rs.getObject(1, UUID.class), name);
        });
        return names;
    }

    /** The most-seen best-ranked name among the members; ties break alphabetically. */
    static String displayName(Set<UUID> members, Map<UUID, String> rankedNames) {
        Map<String, Integer> counts = new TreeMap<>();
        for (UUID member : members) {
            String name = rankedNames.get(member);
            if (name != null) counts.merge(name, 1, Integer::sum);
        }
        String best = counts.entrySet().stream()
                .min(Comparator.comparing((Map.Entry<String, Integer> e) -> e.getKey().charAt(0))
                        .thenComparing(e -> -e.getValue())
                        .thenComparing(Map.Entry::getKey))
                .map(Map.Entry::getKey)
                .orElse("3unknown");
        String name = best.substring(1);
        return name.length() > 255 ? name.substring(0, 255) : name;
    }

    private void pin(UUID a, UUID b, String actor) {
        if (a.equals(b)) return;
        Pair p = Pair.of(a, b);
        jdbc.update("""
                INSERT INTO asset_link_edge (id, left_asset_id, right_asset_id, rule, matched_values, pinned, actor)
                VALUES (?, ?, ?, 'MANUAL', '{}'::jsonb, true, ?)
                ON CONFLICT (left_asset_id, right_asset_id, rule) DO NOTHING
                """, UUID.randomUUID(), p.left(), p.right(), actor);
    }

    private void unpin(UUID a, UUID b) {
        Pair p = Pair.of(a, b);
        jdbc.update("DELETE FROM asset_link_edge WHERE left_asset_id = ? AND right_asset_id = ? AND pinned", p.left(), p.right());
    }

    private void block(UUID a, UUID b, String reason, String actor) {
        Pair p = Pair.of(a, b);
        jdbc.update("""
                INSERT INTO asset_link_block (left_asset_id, right_asset_id, reason, actor) VALUES (?, ?, ?, ?)
                ON CONFLICT (left_asset_id, right_asset_id) DO NOTHING
                """, p.left(), p.right(), truncate(reason, 500), actor);
    }

    private void unblock(UUID a, UUID b) {
        if (a.equals(b)) return;
        Pair p = Pair.of(a, b);
        jdbc.update("DELETE FROM asset_link_block WHERE left_asset_id = ? AND right_asset_id = ?", p.left(), p.right());
    }

    private void event(String type, UUID canonicalId, UUID assetId, Map<String, ?> payload, String actor) {
        jdbc.update("""
                INSERT INTO asset_link_event (id, event_type, canonical_asset_id, asset_id, payload, actor)
                VALUES (?, ?, ?, ?, ?::jsonb, ?)
                """, UUID.randomUUID(), type, canonicalId, assetId, json(payload), actor == null ? SYSTEM_ACTOR : actor);
    }

    private void requireActiveCanonical(UUID canonicalId) {
        List<String> status = jdbc.queryForList("SELECT status FROM canonical_asset WHERE id = ?", String.class, canonicalId);
        if (status.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Canonical asset not found.");
        if (!"ACTIVE".equals(status.get(0))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "The canonical asset is " + status.get(0) + ".");
        }
    }

    private String canonicalType(UUID canonicalId) {
        return jdbc.queryForObject("SELECT asset_type FROM canonical_asset WHERE id = ?", String.class, canonicalId);
    }

    private UUID requireMemberCanonical(UUID assetId) {
        UUID canonical = canonicalOf(assetId);
        if (canonical == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "The asset has not been evaluated for linking yet.");
        }
        return canonical;
    }

    private UUID canonicalOf(UUID assetId) {
        List<UUID> rows = jdbc.queryForList("SELECT canonical_asset_id FROM canonical_asset_member WHERE asset_id = ?", UUID.class, assetId);
        return rows.isEmpty() ? null : rows.get(0);
    }

    private List<UUID> members(UUID canonicalId) {
        return jdbc.queryForList("SELECT asset_id FROM canonical_asset_member WHERE canonical_asset_id = ? ORDER BY asset_id",
                UUID.class, canonicalId);
    }

    private record ReviewRow(String kind, List<UUID> assetIds) {
    }

    private ReviewRow requireOpenReview(UUID id) {
        List<ReviewRow> rows = jdbc.query("SELECT kind, asset_ids, status FROM asset_link_review_item WHERE id = ?", (rs, i) -> {
            if (!"OPEN".equals(rs.getString(3))) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "The review item is " + rs.getString(3) + ".");
            }
            UUID[] ids = (UUID[]) rs.getArray(2).getArray();
            return new ReviewRow(rs.getString(1), List.of(ids));
        }, id);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Review item not found.");
        return rows.get(0);
    }

    /** A fingerprint of the request and the current members of every affected canonical asset. */
    private String token(Action action, UUID canonicalId, UUID assetId, UUID reviewItemId, Resolution resolution, List<UUID> affected) {
        StringBuilder state = new StringBuilder(action.name()).append('|').append(canonicalId).append('|').append(assetId)
                .append('|').append(reviewItemId).append('|').append(resolution);
        for (UUID canonical : new TreeSet<>(affected)) {
            state.append('|').append(canonical).append(':').append(members(canonical));
        }
        return AssetIdentityObservationService.sha256(state.toString());
    }

    private void requireToken(Action action, UUID canonicalId, UUID assetId, UUID reviewItemId, Resolution resolution, String token) {
        if (token == null || token.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "previewToken is required; call link-preview first.");
        }
        Preview current = preview(action, canonicalId, assetId, reviewItemId, resolution);
        if (!current.previewToken().equals(token)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "The linked assets changed since the preview; preview again.");
        }
    }

    private String json(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String uuidArray(List<UUID> ids) {
        StringBuilder out = new StringBuilder("{");
        for (int i = 0; i < ids.size(); i++) {
            if (i > 0) out.append(',');
            out.append(ids.get(i));
        }
        return out.append('}').toString();
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
