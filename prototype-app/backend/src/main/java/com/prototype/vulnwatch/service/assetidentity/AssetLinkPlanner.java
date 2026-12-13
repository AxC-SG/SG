package com.prototype.vulnwatch.service.assetidentity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;

/**
 * Pure, deterministic host linking (asset dedup requirements §8, §9.3). No database access: {@link AssetLinkingService}
 * loads the inputs and applies the plan. The same inputs always give the same plan, whatever their order.
 *
 * <ol>
 *   <li>Rules H1–H3 produce an edge between every two source assets that share a strong key. A key shared by more than
 *       {@code maxKeyAssets} assets is skipped and reported (a bad key, such as an unfiltered serial).</li>
 *   <li>Blocked pairs drop their direct edge; pinned (manual) edges are always added.</li>
 *   <li>Connected components are checked against the constraints. A component that violates one is not linked by rules:
 *       it falls back to the parts its pinned edges hold together, and a review item records why.</li>
 *   <li>Canonical IDs are assigned so they stay stable (§8.5).</li>
 * </ol>
 */
public final class AssetLinkPlanner {

    public static final String H1 = "H1";
    public static final String H2 = "H2";
    public static final String H3 = "H3";
    public static final String H4 = "H4";
    public static final String H5 = "H5";
    public static final String H6 = "H6";
    public static final String H7 = "H7";
    public static final String H8 = "H8";
    public static final String I1 = "I1";
    public static final String R1 = "R1";
    public static final String MANUAL = "MANUAL";
    /** At most this many suggestions are produced by one evaluation, so a noisy network cannot flood the queue. */
    public static final int MAX_SUGGESTIONS = 500;

    /**
     * One source asset and its identity signals. {@code sourceKey} is source system + connector instance (§9.3).
     * {@code shortHostname} is null unless it passed the §9.1 filters; {@code fqdn} likewise.
     */
    public record Node(UUID assetId, Instant createdAt, String sourceKey, String cloudProvider, String cloudInstanceId,
                       String cmdbObjectId, String serialNumber, String biosUuid, String shortHostname, String fqdn,
                       List<String> macAddresses, List<String> privateIps) {
        public Node {
            macAddresses = macAddresses == null ? List.of() : List.copyOf(macAddresses);
            privateIps = privateIps == null ? List.of() : List.copyOf(privateIps);
        }

        /** A node with strong keys only (H1-H3). */
        public Node(UUID assetId, Instant createdAt, String sourceKey, String cloudProvider, String cloudInstanceId,
                    String cmdbObjectId, String serialNumber, String biosUuid) {
            this(assetId, createdAt, sourceKey, cloudProvider, cloudInstanceId, cmdbObjectId, serialNumber, biosUuid,
                    null, null, List.of(), List.of());
        }
    }

    /** Which rules run. Medium-key rules (H4-H6 auto, H7-H8 suggestions) are Phase 3 (§8.2). */
    public record Rules(boolean mediumKeys) {
        public static final Rules STRONG_ONLY = new Rules(false);
        public static final Rules ALL = new Rules(true);
    }

    /**
     * An undirected pair, stored with the smaller ID first in PostgreSQL's order. {@link UUID#compareTo} compares signed
     * halves and disagrees with PostgreSQL's unsigned byte order for some pairs; the lowercase hex form does not.
     */
    public record Pair(UUID left, UUID right) {
        public static Pair of(UUID a, UUID b) {
            return a.toString().compareTo(b.toString()) <= 0 ? new Pair(a, b) : new Pair(b, a);
        }
    }

    public record Edge(Pair pair, String rule, Map<String, String> matchedValues) {
    }

    public record Review(String kind, String itemKey, List<UUID> assetIds, Map<String, Object> evidence) {
    }

    public record Limits(int maxKeyAssets, int maxGroupSize) {
        public static final Limits DEFAULT = new Limits(50, 20);
    }

    /** The current state of a canonical asset, for ID assignment. */
    public record Canonical(UUID id, Instant createdAt) {
    }

    /** Where each group's members end up. {@code canonicalId} is null for a group that needs a new canonical asset. */
    public record Assignment(Set<UUID> members, UUID canonicalId, Set<UUID> mergedFrom, boolean manual) {
    }

    public record Plan(List<Set<UUID>> groups, List<Edge> edges, List<Review> reviews, Set<Pair> pinnedPairs) {
    }

    private AssetLinkPlanner() {
    }

    /** Rule edges among the nodes (H1–H3), plus reviews for oversize keys. */
    public static List<Edge> ruleEdges(Collection<Node> nodes, Limits limits, List<Review> reviews) {
        return ruleEdges(nodes, limits, reviews, Rules.STRONG_ONLY);
    }

    /** Rule edges among the nodes: H1–H3, and H4–H6 when medium keys are on. Oversize keys become reviews. */
    public static List<Edge> ruleEdges(Collection<Node> nodes, Limits limits, List<Review> reviews, Rules rules) {
        List<Node> sorted = nodes.stream().sorted(Comparator.comparing(Node::assetId)).toList();
        List<Edge> edges = new ArrayList<>();
        // H1: provider + cloud instance ID.
        keyEdges(edges, reviews, limits, H1, "cloudInstanceId", bucket(sorted,
                n -> n.cloudInstanceId() == null ? null : n.cloudProvider() + "|" + n.cloudInstanceId()));
        // H2: a CMDB object ID equal to a cloud instance ID. Only buckets holding both kinds make edges.
        Map<String, List<Node>> byInstanceValue = new TreeMap<>();
        for (Node n : sorted) {
            if (n.cloudInstanceId() != null) byInstanceValue.computeIfAbsent(n.cloudInstanceId(), k -> new ArrayList<>()).add(n);
        }
        for (Node n : sorted) {
            if (n.cmdbObjectId() != null && byInstanceValue.containsKey(n.cmdbObjectId())
                    && !byInstanceValue.get(n.cmdbObjectId()).contains(n)) {
                byInstanceValue.get(n.cmdbObjectId()).add(n);
            }
        }
        Map<String, List<Node>> h2 = new TreeMap<>();
        byInstanceValue.forEach((value, members) -> {
            if (members.stream().anyMatch(m -> value.equals(m.cmdbObjectId()) && !value.equals(m.cloudInstanceId()))) {
                h2.put(value, members);
            }
        });
        keyEdges(edges, reviews, limits, H2, "cmdbObjectId", h2);
        // H3: a serial number that passed the exclusion list when it was observed.
        keyEdges(edges, reviews, limits, H3, "serialNumber", bucket(sorted, Node::serialNumber));
        if (rules.mediumKeys()) {
            // H4: BIOS/SMBIOS UUID that passed the exclusion list.
            keyEdges(edges, reviews, limits, H4, "biosUuid", bucket(sorted, Node::biosUuid));
            // H5: a usable short hostname together with a shared MAC address.
            keyEdges(edges, reviews, limits, H5, "shortHostname+mac", multiBucket(sorted, n -> n.shortHostname() == null
                    ? List.of() : n.macAddresses().stream().map(mac -> n.shortHostname() + "|" + mac).toList()));
            // H6: a usable FQDN together with a shared private IP.
            keyEdges(edges, reviews, limits, H6, "fqdn+privateIp", multiBucket(sorted, n -> n.fqdn() == null
                    ? List.of() : n.privateIps().stream().map(ip -> n.fqdn() + "|" + ip).toList()));
        }
        return edges;
    }

    /**
     * Edges for images (I1, digest) and repositories (R1, normalized key). These keys are exact content or location
     * identity, so the host constraints on sources and unique properties do not apply; oversize keys are still skipped.
     */
    public static List<Edge> artifactEdges(Collection<Node> nodes, Map<UUID, String> keyByAsset, String rule, String property,
                                           Limits limits, List<Review> reviews) {
        List<Node> sorted = nodes.stream().sorted(Comparator.comparing(Node::assetId)).toList();
        List<Edge> edges = new ArrayList<>();
        keyEdges(edges, reviews, limits, rule, property, bucket(sorted, n -> keyByAsset.get(n.assetId())));
        return edges;
    }

    /** A node for an image or repository asset: its own source, so the same-source constraint never applies. */
    public static Node artifactNode(UUID assetId, Instant createdAt) {
        return new Node(assetId, createdAt, "artifact#" + assetId, null, null, null, null, null);
    }

    /**
     * Review-only suggestions (§8.2 H7, H8) between assets that the plan left in different groups. H7 pairs a usable
     * short hostname with a private IP; H8 pairs a MAC with a private IP, using only values that one source reports
     * for a single asset (a value two assets of one source share is not identity). Blocked pairs are never suggested.
     */
    public static List<Review> suggestions(Collection<Node> nodes, List<Set<UUID>> groups, Set<Pair> blocked, Limits limits) {
        List<Node> sorted = nodes.stream().sorted(Comparator.comparing(Node::assetId)).toList();
        Map<UUID, Integer> groupOf = new HashMap<>();
        for (int i = 0; i < groups.size(); i++) {
            for (UUID member : groups.get(i)) groupOf.put(member, i);
        }
        Map<String, Integer> perSourceMac = new HashMap<>();
        Map<String, Integer> perSourceIp = new HashMap<>();
        for (Node n : sorted) {
            n.macAddresses().forEach(mac -> perSourceMac.merge(n.sourceKey() + "|" + mac, 1, Integer::sum));
            n.privateIps().forEach(ip -> perSourceIp.merge(n.sourceKey() + "|" + ip, 1, Integer::sum));
        }
        Map<String, Map<String, String>> matched = new TreeMap<>();
        Map<String, String> ruleOf = new TreeMap<>();
        Map<String, List<UUID>> pairs = new TreeMap<>();
        java.util.function.BiConsumer<String, Map<String, List<Node>>> collect = (rule, buckets) -> buckets.forEach((value, members) -> {
            if (members.size() < 2 || members.size() > limits.maxGroupSize()) return;
            for (int i = 0; i < members.size(); i++) {
                for (int j = i + 1; j < members.size(); j++) {
                    Node a = members.get(i);
                    Node b = members.get(j);
                    if (a.sourceKey().equals(b.sourceKey())) continue;
                    if (Objects.equals(groupOf.get(a.assetId()), groupOf.get(b.assetId()))) continue;
                    Pair pair = Pair.of(a.assetId(), b.assetId());
                    if (blocked.contains(pair)) continue;
                    String key = pair.left() + "," + pair.right();
                    if (pairs.containsKey(key)) continue; // H7 outranks H8 for the same pair
                    pairs.put(key, List.of(pair.left(), pair.right()));
                    ruleOf.put(key, rule);
                    String[] parts = value.split("\\|", 2);
                    Map<String, String> values = new LinkedHashMap<>();
                    values.put(rule.equals(H7) ? "shortHostname" : "mac", parts[0]);
                    values.put("privateIp", parts[1]);
                    matched.put(key, values);
                }
            }
        });
        collect.accept(H7, multiBucket(sorted, n -> n.shortHostname() == null ? List.of()
                : n.privateIps().stream().map(ip -> n.shortHostname() + "|" + ip).toList()));
        collect.accept(H8, multiBucket(sorted, n -> {
            List<String> keys = new ArrayList<>();
            for (String mac : n.macAddresses()) {
                if (perSourceMac.get(n.sourceKey() + "|" + mac) != 1) continue;
                for (String ip : n.privateIps()) {
                    if (perSourceIp.get(n.sourceKey() + "|" + ip) == 1) keys.add(mac + "|" + ip);
                }
            }
            return keys;
        }));
        List<Review> out = new ArrayList<>();
        for (Map.Entry<String, List<UUID>> entry : pairs.entrySet()) {
            if (out.size() >= MAX_SUGGESTIONS) break;
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("reason", "WEAK_KEY_MATCH");
            evidence.put("rule", ruleOf.get(entry.getKey()));
            evidence.put("matchedValues", matched.get(entry.getKey()));
            out.add(review("SUGGESTION", entry.getValue(), evidence));
        }
        return out;
    }

    public static Plan plan(Collection<Node> nodes, List<Edge> ruleEdges, Set<Pair> pinned, Set<Pair> blocked, Limits limits,
                            List<Review> reviews) {
        Map<UUID, Node> byId = new TreeMap<>();
        nodes.forEach(n -> byId.put(n.assetId(), n));
        List<Edge> usable = new ArrayList<>();
        for (Edge edge : ruleEdges) {
            if (!blocked.contains(edge.pair()) && byId.containsKey(edge.pair().left()) && byId.containsKey(edge.pair().right())) {
                usable.add(edge);
            }
        }
        Set<Pair> pinnedPresent = new TreeSet<>(Comparator.comparing(Pair::left).thenComparing(Pair::right));
        for (Pair p : pinned) {
            if (byId.containsKey(p.left()) && byId.containsKey(p.right())) pinnedPresent.add(p);
        }

        UnionFind all = new UnionFind(byId.keySet());
        List<Edge> spanning = new ArrayList<>();
        for (Edge e : usable) {
            if (!all.same(e.pair().left(), e.pair().right())) {
                all.union(e.pair().left(), e.pair().right());
                spanning.add(e);
            }
        }
        pinnedPresent.forEach(p -> all.union(p.left(), p.right()));

        List<Set<UUID>> groups = new ArrayList<>();
        Set<UUID> linkedByRules = new HashSet<>();
        for (Set<UUID> component : all.components()) {
            if (component.size() == 1) {
                groups.add(component);
                continue;
            }
            Review violation = violation(component, byId, blocked, limits);
            if (violation == null) {
                groups.add(component);
                linkedByRules.addAll(component);
                continue;
            }
            reviews.add(violation);
            UnionFind pinnedOnly = new UnionFind(component);
            pinnedPresent.forEach(p -> {
                if (component.contains(p.left())) pinnedOnly.union(p.left(), p.right());
            });
            groups.addAll(pinnedOnly.components());
        }
        // Keep only the rule edges inside a linked group: they are the "why linked" explanation.
        UnionFind finalGroups = new UnionFind(byId.keySet());
        groups.forEach(g -> {
            UUID first = g.iterator().next();
            g.forEach(member -> finalGroups.union(first, member));
        });
        List<Edge> kept = spanning.stream()
                .filter(e -> linkedByRules.contains(e.pair().left()) && finalGroups.same(e.pair().left(), e.pair().right()))
                .toList();
        groups.sort(Comparator.comparing(g -> g.iterator().next()));
        return new Plan(groups, kept, reviews, pinnedPresent);
    }

    /**
     * Stable canonical IDs (§8.5). A canonical asset's heir is the group that holds its oldest current member. A group
     * keeps the earliest-created canonical among those it is heir to; the others are merged into it. A group that is
     * heir to none gets a new canonical asset.
     */
    public static List<Assignment> assign(List<Set<UUID>> groups, Map<UUID, UUID> currentCanonical, Map<UUID, Canonical> canonicals,
                                          Map<UUID, Instant> assetCreatedAt, Set<Pair> pinned) {
        Map<UUID, UUID> groupOf = new HashMap<>();
        for (int i = 0; i < groups.size(); i++) {
            for (UUID member : groups.get(i)) groupOf.put(member, uuidOfIndex(i));
        }
        Comparator<UUID> oldestFirst = Comparator.comparing((UUID a) -> assetCreatedAt.getOrDefault(a, Instant.MAX))
                .thenComparing(Function.identity());
        Map<UUID, UUID> oldestMember = new TreeMap<>();
        currentCanonical.forEach((asset, canonical) -> {
            if (!groupOf.containsKey(asset)) return;
            oldestMember.merge(canonical, asset, (a, b) -> oldestFirst.compare(a, b) <= 0 ? a : b);
        });
        Map<UUID, List<UUID>> heirTo = new HashMap<>();
        oldestMember.forEach((canonical, asset) -> heirTo.computeIfAbsent(groupOf.get(asset), k -> new ArrayList<>()).add(canonical));

        Comparator<UUID> earliestCanonical = Comparator.comparing(
                (UUID c) -> canonicals.containsKey(c) ? canonicals.get(c).createdAt() : Instant.MAX).thenComparing(Function.identity());
        List<Assignment> out = new ArrayList<>();
        for (int i = 0; i < groups.size(); i++) {
            Set<UUID> group = groups.get(i);
            List<UUID> eligible = new ArrayList<>(heirTo.getOrDefault(uuidOfIndex(i), List.of()));
            eligible.sort(earliestCanonical);
            UUID survivor = eligible.isEmpty() ? null : eligible.get(0);
            Set<UUID> merged = new LinkedHashSet<>(eligible.size() > 1 ? eligible.subList(1, eligible.size()) : List.of());
            boolean manual = pinned.stream().anyMatch(p -> group.contains(p.left()) && group.contains(p.right()));
            out.add(new Assignment(group, survivor, merged, manual));
        }
        return out;
    }

    /** The first constraint a component breaks (§9.3), as a review item, or null. */
    static Review violation(Set<UUID> component, Map<UUID, Node> byId, Set<Pair> blocked, Limits limits) {
        List<UUID> ids = new ArrayList<>(new TreeSet<>(component));
        if (ids.size() > limits.maxGroupSize()) {
            return review("OVERSIZE", ids, Map.of("reason", "GROUP_TOO_LARGE", "size", ids.size(), "limit", limits.maxGroupSize()));
        }
        for (Pair p : blocked) {
            if (component.contains(p.left()) && component.contains(p.right())) {
                return review("CONFLICT", ids, Map.of("reason", "BLOCKED_PAIR", "assetIds", List.of(p.left(), p.right())));
            }
        }
        Map<String, Set<String>> unique = new TreeMap<>();
        Map<String, Set<UUID>> bySource = new TreeMap<>();
        for (UUID id : ids) {
            Node n = byId.get(id);
            if (n.cloudInstanceId() != null) unique.computeIfAbsent("cloudInstanceId:" + n.cloudProvider(), k -> new TreeSet<>()).add(n.cloudInstanceId());
            if (n.serialNumber() != null) unique.computeIfAbsent("serialNumber", k -> new TreeSet<>()).add(n.serialNumber());
            if (n.biosUuid() != null) unique.computeIfAbsent("biosUuid", k -> new TreeSet<>()).add(n.biosUuid());
            bySource.computeIfAbsent(n.sourceKey(), k -> new TreeSet<>()).add(id);
        }
        for (Map.Entry<String, Set<String>> entry : unique.entrySet()) {
            if (entry.getValue().size() > 1) {
                return review("CONFLICT", ids, Map.of("reason", "CONFLICTING_VALUES", "property", entry.getKey(),
                        "values", List.copyOf(entry.getValue())));
            }
        }
        for (Map.Entry<String, Set<UUID>> entry : bySource.entrySet()) {
            if (entry.getValue().size() > 1) {
                return review("SAME_SOURCE", ids, Map.of("reason", "TWO_MEMBERS_FROM_ONE_SOURCE", "source", entry.getKey(),
                        "assetIds", List.copyOf(entry.getValue())));
            }
        }
        return null;
    }

    private static Review review(String kind, List<UUID> sortedIds, Map<String, Object> evidence) {
        StringBuilder key = new StringBuilder(kind).append(':');
        sortedIds.forEach(id -> key.append(id).append(','));
        return new Review(kind, kind + ":" + AssetIdentityObservationService.sha256(key.toString()), sortedIds, evidence);
    }

    private static Map<String, List<Node>> bucket(List<Node> sorted, Function<Node, String> key) {
        Map<String, List<Node>> out = new TreeMap<>();
        for (Node n : sorted) {
            String k = key.apply(n);
            if (k != null) out.computeIfAbsent(k, ignored -> new ArrayList<>()).add(n);
        }
        return out;
    }

    private static Map<String, List<Node>> multiBucket(List<Node> sorted, Function<Node, List<String>> keys) {
        Map<String, List<Node>> out = new TreeMap<>();
        for (Node n : sorted) {
            for (String k : new TreeSet<>(keys.apply(n))) out.computeIfAbsent(k, ignored -> new ArrayList<>()).add(n);
        }
        return out;
    }

    private static void keyEdges(List<Edge> edges, List<Review> reviews, Limits limits, String rule, String property,
                                  Map<String, List<Node>> buckets) {
        buckets.forEach((value, members) -> {
            if (members.size() < 2) return;
            List<UUID> ids = members.stream().map(Node::assetId).sorted().toList();
            if (ids.size() > limits.maxKeyAssets()) {
                // A key this common is not identity; record it once per key, without the full member list.
                reviews.add(new Review("OVERSIZE", "OVERSIZE:" + rule + ":" + AssetIdentityObservationService.sha256(value),
                        ids.subList(0, Math.min(ids.size(), limits.maxGroupSize())),
                        Map.of("reason", "KEY_SHARED_BY_TOO_MANY_ASSETS", "rule", rule, "property", property, "value", value,
                                "assetCount", ids.size(), "limit", limits.maxKeyAssets())));
                return;
            }
            // Every pair shares the key, so a block between two members does not cut the others apart. The plan keeps
            // only the edges that join groups, so at most size - 1 of them are stored.
            Map<String, String> matched = new LinkedHashMap<>();
            matched.put(property, value);
            for (int i = 0; i < ids.size(); i++) {
                for (int j = i + 1; j < ids.size(); j++) {
                    edges.add(new Edge(Pair.of(ids.get(i), ids.get(j)), rule, matched));
                }
            }
        });
    }

    private static UUID uuidOfIndex(int index) {
        return new UUID(0L, index);
    }

    /** Union-find whose components come out in a deterministic order (by smallest member). */
    static final class UnionFind {
        private final Map<UUID, UUID> parent = new HashMap<>();

        UnionFind(Collection<UUID> ids) {
            ids.forEach(id -> parent.put(id, id));
        }

        UUID find(UUID id) {
            UUID root = id;
            while (!parent.get(root).equals(root)) root = parent.get(root);
            UUID current = id;
            while (!parent.get(current).equals(root)) {
                UUID next = parent.get(current);
                parent.put(current, root);
                current = next;
            }
            return root;
        }

        void union(UUID a, UUID b) {
            UUID ra = find(a);
            UUID rb = find(b);
            if (ra.equals(rb)) return;
            // The smaller ID is always the root, so the result does not depend on union order.
            if (ra.compareTo(rb) < 0) parent.put(rb, ra);
            else parent.put(ra, rb);
        }

        boolean same(UUID a, UUID b) {
            return find(a).equals(find(b));
        }

        List<Set<UUID>> components() {
            Map<UUID, Set<UUID>> byRoot = new TreeMap<>();
            for (UUID id : new TreeSet<>(parent.keySet())) byRoot.computeIfAbsent(find(id), k -> new TreeSet<>()).add(id);
            return new ArrayList<>(byRoot.values());
        }
    }
}
