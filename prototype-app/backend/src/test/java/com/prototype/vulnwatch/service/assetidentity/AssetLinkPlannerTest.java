package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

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
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Asset dedup requirements §8.2, §8.5, §9.3 and the negative cases of §15. */
class AssetLinkPlannerTest {

    private static final Instant T0 = Instant.parse("2026-12-01T00:00:00Z");

    private static UUID id(int n) {
        return new UUID(0L, n);
    }

    private static Node node(int n, String source, String provider, String instance, String objectId, String serial) {
        return new Node(id(n), T0.plusSeconds(n), source, provider, instance, objectId, serial, null);
    }

    private static Plan plan(List<Node> nodes, Set<Pair> pinned, Set<Pair> blocked) {
        List<Review> reviews = new ArrayList<>();
        List<Edge> edges = AssetLinkPlanner.ruleEdges(nodes, Limits.DEFAULT, reviews);
        return AssetLinkPlanner.plan(nodes, edges, pinned, blocked, Limits.DEFAULT, reviews);
    }

    private static Set<UUID> groupOf(Plan plan, int n) {
        return plan.groups().stream().filter(g -> g.contains(id(n))).findFirst().orElseThrow();
    }

    @Test
    void walrusServerFromFiveSourcesBecomesOneHost() {
        // One EC2 instance seen by AWS, ServiceNow (object_id), SCCM (serial), Intune (serial) and a second AWS target.
        List<Node> nodes = List.of(
                node(1, "aws", "aws", "i-0abc123def4567890", null, null),
                node(2, "servicenow", null, null, "i-0abc123def4567890", "c02xk1abjg5h"),
                node(3, "sccm", null, null, null, "c02xk1abjg5h"),
                node(4, "patch-intune", null, null, null, "c02xk1abjg5h"),
                node(5, "aws#target-2", "aws", "i-0abc123def4567890", null, null));
        Plan plan = plan(nodes, Set.of(), Set.of());

        assertThat(plan.groups()).hasSize(1);
        assertThat(groupOf(plan, 1)).containsExactlyInAnyOrder(id(1), id(2), id(3), id(4), id(5));
        assertThat(plan.edges()).extracting(Edge::rule).contains("H1", "H2", "H3");
        assertThat(plan.reviews()).isEmpty();
    }

    @Test
    void sameShortHostnameInDifferentDomainsStaysSeparate() {
        // H9: a hostname alone never links; these two have no strong key in common.
        List<Node> nodes = List.of(node(1, "servicenow", null, null, null, null), node(2, "sccm", null, null, null, null));
        assertThat(plan(nodes, Set.of(), Set.of()).groups()).hasSize(2);
    }

    @Test
    void excludedSerialNeverReachesThePlanner() {
        // Observations store only serials that passed the exclusion list, so two OEM-placeholder devices have none.
        assertThat(IdentityExclusions.usableSerial("To be filled by O.E.M.")).isNull();
        List<Node> nodes = List.of(node(1, "sccm", null, null, null, null), node(2, "patch-intune", null, null, null, null));
        assertThat(plan(nodes, Set.of(), Set.of()).groups()).hasSize(2);
    }

    @Test
    void conflictingInstanceIdsAreNotLinkedAndOpenAReview() {
        // Two different EC2 instances that share a (cloned) serial.
        List<Node> nodes = List.of(
                node(1, "aws", "aws", "i-0000000000000000a", null, "c02xk1abjg5h"),
                node(2, "aws#target-2", "aws", "i-0000000000000000b", null, "c02xk1abjg5h"));
        Plan plan = plan(nodes, Set.of(), Set.of());

        assertThat(plan.groups()).hasSize(2);
        assertThat(plan.edges()).isEmpty();
        assertThat(plan.reviews()).singleElement().satisfies(r -> {
            assertThat(r.kind()).isEqualTo("CONFLICT");
            assertThat(r.evidence()).containsEntry("property", "cloudInstanceId:aws");
        });
    }

    @Test
    void twoMembersFromOneSourceNeedReview() {
        List<Node> nodes = List.of(node(1, "sccm", null, null, null, "c02xk1abjg5h"), node(2, "sccm", null, null, null, "c02xk1abjg5h"));
        Plan plan = plan(nodes, Set.of(), Set.of());
        assertThat(plan.groups()).hasSize(2);
        assertThat(plan.reviews()).singleElement().extracting(Review::kind).isEqualTo("SAME_SOURCE");
    }

    @Test
    void keySharedByMoreThanFiftyAssetsIsSkipped() {
        List<Node> nodes = new ArrayList<>();
        for (int i = 1; i <= 51; i++) nodes.add(node(i, "source-" + i, null, null, null, "c02xk1abjg5h"));
        Plan plan = plan(nodes, Set.of(), Set.of());
        assertThat(plan.groups()).hasSize(51);
        assertThat(plan.reviews()).singleElement().satisfies(r -> {
            assertThat(r.kind()).isEqualTo("OVERSIZE");
            assertThat(r.evidence()).containsEntry("assetCount", 51);
        });
    }

    @Test
    void groupLargerThanTwentyNeedsReview() {
        List<Node> nodes = new ArrayList<>();
        for (int i = 1; i <= 21; i++) nodes.add(node(i, "source-" + i, null, null, null, "c02xk1abjg5h"));
        Plan plan = plan(nodes, Set.of(), Set.of());
        assertThat(plan.groups()).hasSize(21);
        assertThat(plan.reviews()).singleElement().satisfies(r -> assertThat(r.evidence()).containsEntry("reason", "GROUP_TOO_LARGE"));
    }

    @Test
    void blockedPairIsNeverLinkedByARule() {
        List<Node> nodes = List.of(node(1, "sccm", null, null, null, "c02xk1abjg5h"), node(2, "patch-intune", null, null, null, "c02xk1abjg5h"));
        Plan plan = plan(nodes, Set.of(), Set.of(Pair.of(id(1), id(2))));
        assertThat(plan.groups()).hasSize(2);
    }

    @Test
    void blockedPairReachedThroughAThirdAssetMakesAConflict() {
        // 1-2 blocked, but 1 and 2 both share a serial with 3: the group is not linked.
        List<Node> nodes = List.of(
                node(1, "sccm", null, null, null, "c02xk1abjg5h"),
                node(2, "patch-intune", null, null, null, "c02xk1abjg5h"),
                node(3, "servicenow", null, null, null, "c02xk1abjg5h"));
        Plan plan = plan(nodes, Set.of(), Set.of(Pair.of(id(1), id(2))));
        assertThat(plan.groups()).hasSize(3);
        assertThat(plan.reviews()).singleElement().satisfies(r -> assertThat(r.evidence()).containsEntry("reason", "BLOCKED_PAIR"));
    }

    @Test
    void manualLinkWinsOverAConstraint() {
        // Human decisions win (§5.4): a pinned pair stays linked even though the serials conflict.
        List<Node> nodes = List.of(node(1, "sccm", null, null, null, "serial-aaaa"), node(2, "patch-intune", null, null, null, "serial-bbbb"));
        Plan plan = plan(nodes, Set.of(Pair.of(id(1), id(2))), Set.of());
        assertThat(plan.groups()).hasSize(1);
        assertThat(plan.edges()).isEmpty();
    }

    @Test
    void planDoesNotDependOnInputOrder() {
        List<Node> nodes = new ArrayList<>(List.of(
                node(1, "aws", "aws", "i-0abc123def4567890", null, null),
                node(2, "servicenow", null, null, "i-0abc123def4567890", "c02xk1abjg5h"),
                node(3, "sccm", null, null, null, "c02xk1abjg5h"),
                node(4, "sccm", null, null, null, "other-serial-1")));
        Plan first = plan(nodes, Set.of(), Set.of());
        Collections.reverse(nodes);
        Plan second = plan(nodes, Set.of(), Set.of());
        assertThat(second.groups()).isEqualTo(first.groups());
        assertThat(second.edges()).isEqualTo(first.edges());
    }

    @Test
    void newGroupGetsNewCanonicalAndMergeKeepsTheEarliest() {
        UUID older = UUID.randomUUID();
        UUID newer = UUID.randomUUID();
        Map<UUID, UUID> current = Map.of(id(1), older, id(2), newer);
        Map<UUID, Canonical> canonicals = Map.of(older, new Canonical(older, T0), newer, new Canonical(newer, T0.plusSeconds(60)));
        Map<UUID, Instant> created = Map.of(id(1), T0, id(2), T0.plusSeconds(1), id(3), T0.plusSeconds(2));

        List<Assignment> assignments = AssetLinkPlanner.assign(
                List.of(Set.of(id(1), id(2)), Set.of(id(3))), current, canonicals, created, Set.of());

        assertThat(assignments.get(0).canonicalId()).isEqualTo(older);
        assertThat(assignments.get(0).mergedFrom()).containsExactly(newer);
        assertThat(assignments.get(1).canonicalId()).isNull();
    }

    @Test
    void splitKeepsTheIdWithThePartHoldingTheOldestMember() {
        UUID canonical = UUID.randomUUID();
        Map<UUID, UUID> current = new HashMap<>(Map.of(id(1), canonical, id(2), canonical, id(3), canonical));
        Map<UUID, Instant> created = Map.of(id(1), T0.plusSeconds(5), id(2), T0, id(3), T0.plusSeconds(9));

        List<Assignment> assignments = AssetLinkPlanner.assign(
                List.of(Set.of(id(1), id(3)), Set.of(id(2))), current, Map.of(canonical, new Canonical(canonical, T0)), created, Set.of());

        assertThat(assignments.get(1).canonicalId()).isEqualTo(canonical);
        assertThat(assignments.get(0).canonicalId()).isNull();
    }

    @Test
    void groupHeldByAPinnedPairIsMarkedManual() {
        List<Assignment> assignments = AssetLinkPlanner.assign(List.of(Set.of(id(1), id(2))), Map.of(), Map.of(),
                Map.of(id(1), T0, id(2), T0), Set.of(Pair.of(id(1), id(2))));
        assertThat(assignments.get(0).manual()).isTrue();
    }

    @Test
    void pairOrderMatchesPostgresUnsignedUuidOrder() {
        // Java's UUID.compareTo treats 0x8... as negative; PostgreSQL (and the edge check constraint) does not.
        UUID high = UUID.fromString("80000000-0000-0000-0000-000000000000");
        UUID low = UUID.fromString("10000000-0000-0000-0000-000000000000");
        assertThat(Pair.of(high, low).left()).isEqualTo(low);
        assertThat(Pair.of(low, high).left()).isEqualTo(low);
    }
}
