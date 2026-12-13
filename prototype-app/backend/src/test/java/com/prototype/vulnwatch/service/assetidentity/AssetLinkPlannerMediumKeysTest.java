package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Edge;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Limits;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Node;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Pair;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Plan;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Review;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkPlanner.Rules;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Asset dedup requirements §8.2 H4-H8 (Phase 3) and §8.3 I1/R1 (Phase 5). */
class AssetLinkPlannerMediumKeysTest {

    private static final Instant T0 = Instant.parse("2026-12-01T00:00:00Z");

    private static UUID id(int n) {
        return new UUID(0L, n);
    }

    private static Node host(int n, String source, String bios, String shortName, String fqdn, List<String> macs, List<String> ips) {
        return new Node(id(n), T0.plusSeconds(n), source, null, null, null, null, bios, shortName, fqdn, macs, ips);
    }

    private static Plan plan(List<Node> nodes, Rules rules, Set<Pair> blocked, List<Review> reviews) {
        List<Edge> edges = AssetLinkPlanner.ruleEdges(nodes, Limits.DEFAULT, reviews, rules);
        return AssetLinkPlanner.plan(nodes, edges, Set.of(), blocked, Limits.DEFAULT, reviews);
    }

    private static boolean linked(Plan plan, int a, int b) {
        return plan.groups().stream().anyMatch(g -> g.contains(id(a)) && g.contains(id(b)));
    }

    @Test
    void h4LinksOnBiosUuid() {
        List<Node> nodes = List.of(host(1, "sccm", "4c4c4544-0042-3510-8051-b4c04f4a4d32", null, null, List.of(), List.of()),
                host(2, "servicenow", "4c4c4544-0042-3510-8051-b4c04f4a4d32", null, null, List.of(), List.of()));
        Plan plan = plan(nodes, Rules.ALL, Set.of(), new ArrayList<>());
        assertThat(linked(plan, 1, 2)).isTrue();
        assertThat(plan.edges()).extracting(Edge::rule).containsExactly("H4");
    }

    @Test
    void mediumKeysAreIgnoredWhenOnlyStrongRulesRun() {
        List<Node> nodes = List.of(host(1, "sccm", "4c4c4544-0042-3510-8051-b4c04f4a4d32", null, null, List.of(), List.of()),
                host(2, "servicenow", "4c4c4544-0042-3510-8051-b4c04f4a4d32", null, null, List.of(), List.of()));
        assertThat(linked(plan(nodes, Rules.STRONG_ONLY, Set.of(), new ArrayList<>()), 1, 2)).isFalse();
    }

    @Test
    void h5NeedsTheHostnameAndASharedMac() {
        List<Node> nodes = List.of(
                host(1, "sccm", null, "walrus-server", null, List.of("001a2b3c4d5e"), List.of()),
                host(2, "patch-intune", null, "walrus-server", null, List.of("001a2b3c4d5e", "001a2b3c4d5f"), List.of()),
                // Same MAC, different name: not H5.
                host(3, "servicenow", null, "otter-server", null, List.of("001a2b3c4d5e"), List.of()));
        Plan plan = plan(nodes, Rules.ALL, Set.of(), new ArrayList<>());
        assertThat(linked(plan, 1, 2)).isTrue();
        assertThat(linked(plan, 1, 3)).isFalse();
        assertThat(plan.edges()).extracting(Edge::rule).containsExactly("H5");
    }

    @Test
    void h6NeedsTheFqdnAndASharedPrivateIp() {
        List<Node> nodes = List.of(
                host(1, "servicenow", null, "web-01", "web-01.corp-a.com", List.of(), List.of("10.0.0.5")),
                host(2, "sccm", null, "web-01", "web-01.corp-a.com", List.of(), List.of("10.0.0.5")),
                host(3, "patch-bigfix", null, "web-01", "web-01.corp-b.com", List.of(), List.of("10.0.0.5")));
        Plan plan = plan(nodes, Rules.ALL, Set.of(), new ArrayList<>());
        assertThat(linked(plan, 1, 2)).isTrue();
        assertThat(linked(plan, 1, 3)).isFalse();
        assertThat(plan.edges()).extracting(Edge::rule).containsExactly("H6");
    }

    @Test
    void h7SuggestsHostnamePlusPrivateIpButDoesNotLink() {
        List<Node> nodes = List.of(
                host(1, "servicenow", null, "db-07", null, List.of(), List.of("10.1.2.3")),
                host(2, "patch-tanium", null, "db-07", null, List.of(), List.of("10.1.2.3")));
        List<Review> reviews = new ArrayList<>();
        Plan plan = plan(nodes, Rules.ALL, Set.of(), reviews);
        assertThat(linked(plan, 1, 2)).isFalse();
        List<Review> suggestions = AssetLinkPlanner.suggestions(nodes, plan.groups(), Set.of(), Limits.DEFAULT);
        assertThat(suggestions).singleElement().satisfies(r -> {
            assertThat(r.kind()).isEqualTo("SUGGESTION");
            assertThat(r.assetIds()).containsExactly(id(1), id(2));
            assertThat(r.evidence()).containsEntry("rule", "H7");
            assertThat(r.itemKey()).startsWith("SUGGESTION:");
        });
    }

    @Test
    void h8SuggestsMacPlusIpOnlyWhenEachValueIsUniqueWithinItsSource() {
        List<Node> unique = List.of(
                host(1, "servicenow", null, null, null, List.of("001a2b3c4d5e"), List.of("10.1.2.3")),
                host(2, "sccm", null, null, null, List.of("001a2b3c4d5e"), List.of("10.1.2.3")));
        Plan plan = plan(unique, Rules.ALL, Set.of(), new ArrayList<>());
        assertThat(AssetLinkPlanner.suggestions(unique, plan.groups(), Set.of(), Limits.DEFAULT))
                .singleElement().satisfies(r -> assertThat(r.evidence()).containsEntry("rule", "H8"));

        // ServiceNow reports the same MAC for two of its assets: not identity, so no suggestion.
        List<Node> shared = List.of(unique.get(0), unique.get(1),
                host(3, "servicenow", null, null, null, List.of("001a2b3c4d5e"), List.of("10.9.9.9")));
        Plan sharedPlan = plan(shared, Rules.ALL, Set.of(), new ArrayList<>());
        assertThat(AssetLinkPlanner.suggestions(shared, sharedPlan.groups(), Set.of(), Limits.DEFAULT)).isEmpty();
    }

    @Test
    void noSuggestionForLinkedBlockedOrSameSourcePairs() {
        List<Node> nodes = List.of(
                host(1, "servicenow", "4c4c4544-0042-3510-8051-b4c04f4a4d32", "db-07", null, List.of(), List.of("10.1.2.3")),
                host(2, "sccm", "4c4c4544-0042-3510-8051-b4c04f4a4d32", "db-07", null, List.of(), List.of("10.1.2.3")),
                host(3, "patch-tanium", null, "db-07", null, List.of(), List.of("10.1.2.3")),
                host(4, "patch-tanium", null, "db-07", null, List.of(), List.of("10.1.2.3")));
        Set<Pair> blocked = Set.of(Pair.of(id(1), id(3)), Pair.of(id(2), id(3)));
        Plan plan = plan(nodes, Rules.ALL, blocked, new ArrayList<>());
        List<Review> suggestions = AssetLinkPlanner.suggestions(nodes, plan.groups(), blocked, Limits.DEFAULT);
        // 1-2 are linked (H4), 1-3 and 2-3 blocked, 3-4 share a source: only 4 with 1 and with 2 remain.
        assertThat(suggestions).extracting(r -> r.assetIds()).containsExactlyInAnyOrder(
                List.of(id(1), id(4)), List.of(id(2), id(4)));
    }

    @Test
    void imagesLinkByDigestAndRepositoriesByKeyAcrossSourceKeys() {
        List<Node> nodes = List.of(AssetLinkPlanner.artifactNode(id(1), T0), AssetLinkPlanner.artifactNode(id(2), T0.plusSeconds(1)),
                AssetLinkPlanner.artifactNode(id(3), T0.plusSeconds(2)));
        String digest = "sha256:" + "a".repeat(64);
        List<Review> reviews = new ArrayList<>();
        List<Edge> edges = AssetLinkPlanner.artifactEdges(nodes, Map.of(id(1), digest, id(2), digest), AssetLinkPlanner.I1,
                "imageDigest", Limits.DEFAULT, reviews);
        Plan plan = AssetLinkPlanner.plan(nodes, edges, Set.of(), Set.of(), Limits.DEFAULT, reviews);
        assertThat(linked(plan, 1, 2)).isTrue();
        assertThat(linked(plan, 1, 3)).isFalse();
        assertThat(plan.edges()).singleElement().satisfies(e -> {
            assertThat(e.rule()).isEqualTo("I1");
            assertThat(e.matchedValues()).containsEntry("imageDigest", digest);
        });
        assertThat(reviews).isEmpty();
    }
}
