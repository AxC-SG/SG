package com.prototype.vulnwatch.service.ownership.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.ExpectedCount.once;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.OktaDirectoryClient;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Connection;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedGroupRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedMembershipRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedUserRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Page;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderCursor;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderFailure;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

/** The Okta adapter over a mock org: mapping, scan versus incremental reads, cursors and which groups' members are read. */
class OktaDirectoryProviderTest {

    private static final String ORG = "https://acme.okta.com";
    private static final Instant NOW = Instant.parse("2026-11-24T10:00:00Z");
    private static final String NOW_ISO = "2026-11-24T10:00:00.000Z";
    private static final String WATERMARK = "2026-11-24T09:55:00.000Z";
    private final UUID sourceId = UUID.randomUUID();
    private MockRestServiceServer server;
    private OktaDirectoryProvider provider;
    private IdentitySourceService sources;

    @BeforeEach
    void setUp() {
        RestTemplate restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).ignoreExpectOrder(true).build();
        OutboundHostPolicy policy = OutboundHostPolicy.forTests("test=example.test");
        OktaDirectoryClient client = new OktaDirectoryClient(new OutboundHttpClient(restTemplate, policy),
                new OutboundPolicyFactory(new OutboundPolicyDefaults(0, 3, 0, 500, true, true)), policy, new ObjectMapper());
        sources = mock(IdentitySourceService.class);
        provider = new OktaDirectoryProvider(client, sources, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private Connection connect(List<String> groupIds) {
        when(sources.providerConnection(sourceId)).thenReturn(new Connection(Map.of("apiToken", "ssws-secret"),
                Map.of("orgUrl", ORG, "authMode", "API_TOKEN", "groupIds", groupIds)));
        return provider.connect(sourceId);
    }

    private void org(String url, String body, String... links) {
        HttpHeaders headers = new HttpHeaders();
        for (String link : links) headers.add(HttpHeaders.LINK, link);
        server.expect(once(), requestTo(url)).andRespond(withSuccess(body, MediaType.APPLICATION_JSON).headers(headers));
    }

    /** Fetches a table to its end the way the engine does and returns the rows and the final page. */
    private record Drained(List<ObservedRow> rows, Page last) { }

    private Drained drain(Connection c, String table, ProviderCursor from, boolean complete) {
        List<ObservedRow> rows = new ArrayList<>();
        ProviderCursor after = from;
        for (int guard = 0; guard < 50; guard++) {
            Page page = provider.fetch(c, table, after, complete);
            rows.addAll(page.rows());
            if (page.last() || page.rows().isEmpty()) return new Drained(rows, page);
            after = page.next();
        }
        throw new AssertionError("did not finish");
    }

    @Test
    void declaresUsersGroupsAndMembershipsInThatOrder() {
        assertThat(provider.kind()).isEqualTo("OKTA");
        assertThat(provider.tables()).containsExactly("users", "groups", "memberships");
        assertThat(provider.emits("memberships")).containsExactly(DirectoryProviderClient.RowKind.MEMBERSHIP);
    }

    @Test
    void suspendedUserInactive() {
        org(ORG + "/api/v1/users?limit=200", "[{\"id\":\"u1\",\"status\":\"ACTIVE\",\"profile\":{\"login\":\"ada@acme.test\",\"email\":\"ada@acme.test\","
                + "\"firstName\":\"Ada\",\"lastName\":\"Lovelace\",\"employeeNumber\":\"E1\",\"managerId\":\"u9\"}},"
                + "{\"id\":\"u2\",\"status\":\"SUSPENDED\",\"profile\":{\"displayName\":\"Bob\"}},"
                + "{\"id\":\"u3\",\"status\":\"DEPROVISIONED\",\"profile\":{}},"
                + "{\"id\":\"u4\",\"status\":\"LOCKED_OUT\",\"profile\":{}},{\"status\":\"ACTIVE\"}]");
        Drained drained = drain(connect(List.of()), "users", null, true);
        List<ObservedUserRow> users = drained.rows().stream().map(ObservedUserRow.class::cast).toList();
        assertThat(users).hasSize(4);
        assertThat(users.get(0).identity().displayName()).isEqualTo("Ada Lovelace");
        assertThat(users.get(0).identity().email()).isEqualTo("ada@acme.test");
        assertThat(users.get(0).identity().username()).isEqualTo("ada@acme.test");
        assertThat(users.get(0).identity().employeeNumber()).isEqualTo("E1");
        assertThat(users.get(0).managerExternalId()).isEqualTo("u9");
        assertThat(users.get(0).identity().active()).isTrue();
        assertThat(users.get(1).identity().displayName()).isEqualTo("Bob");
        assertThat(users.get(1).identity().active()).isFalse();
        assertThat(users.get(2).identity().active()).isFalse();
        assertThat(users.get(3).identity().active()).as("locked out is still a current account").isTrue();
        assertThat(drained.last().last()).isTrue();
        assertThat(provider.encodeCursor(drained.last().next())).containsEntry("mode", "delta").containsEntry("done", true).containsEntry("since", WATERMARK);
    }

    @Test
    void aScanListsEveryoneAndAnIncrementalRoundSearchesFromTheWatermark() {
        String second = ORG + "/api/v1/users?after=p2&limit=200";
        org(ORG + "/api/v1/users?limit=200", "[{\"id\":\"u1\",\"status\":\"ACTIVE\",\"profile\":{}}]", "<" + second + ">; rel=\"next\"");
        org(second, "[{\"id\":\"u2\",\"status\":\"ACTIVE\",\"profile\":{}}]");
        Drained scan = drain(connect(List.of()), "users", null, true);
        assertThat(scan.rows()).hasSize(2);
        server.verify();

        setUp();
        ProviderCursor done = cursor("users", Map.of("mode", "delta", "done", true, "since", "2026-11-20T00:00:00.000Z", "started", "2026-11-20T00:05:00.000Z"));
        org(OktaDirectoryClient.usersStartUrl(ORG, "2026-11-20T00:00:00.000Z"), "[{\"id\":\"u3\",\"status\":\"DEPROVISIONED\",\"profile\":{}}]");
        Drained incremental = drain(connect(List.of()), "users", done, false);
        assertThat(((ObservedUserRow) incremental.rows().get(0)).identity().active()).as("search returns deprovisioned users").isFalse();
        assertThat(provider.encodeCursor(incremental.last().next())).containsEntry("since", WATERMARK);
        server.verify();
    }

    @Test
    void aStoredScanCursorIsContinuedFromItsPageLinkAndNeverSearchedAsAWatermark() {
        String pageLink = ORG + "/api/v1/users?after=PAGE2&limit=200";
        ProviderCursor scan = cursor("users", Map.of("mode", "scan", "done", false, "started", "2026-11-20T00:05:00.000Z", "url", pageLink));
        org(pageLink, "[{\"id\":\"u9\",\"status\":\"ACTIVE\",\"profile\":{}}]");
        Drained resumed = drain(connect(List.of()), "users", scan, false);
        assertThat(resumed.rows()).hasSize(1);
        assertThat(provider.encodeCursor(resumed.last().next())).containsEntry("mode", "delta").containsEntry("done", true)
                .as("the watermark is the scan's own start (less the margin), so changes since then are searched next; the page link is never used")
                .containsEntry("since", "2026-11-20T00:00:00.000Z");
        server.verify();
    }

    @Test
    void aStoredLinkOutsideTheOrgIsDroppedAndTheTableReadsFromTheStart() {
        ProviderCursor tampered = cursor("users", Map.of("mode", "scan", "done", false, "started", "2026-11-20T00:05:00.000Z", "url", "https://evil.example/api/v1/users?after=1"));
        org(ORG + "/api/v1/users?limit=200", "[]");
        assertThat(drain(connect(List.of()), "users", tampered, false).last().last()).isTrue();
        server.verify();
    }

    @Test
    void groupsAreReadInFullAndMapped() {
        org(ORG + "/api/v1/groups?limit=200", "[{\"id\":\"g1\",\"type\":\"OKTA_GROUP\",\"profile\":{\"name\":\"Platform\"},\"lastMembershipUpdated\":\"2026-11-01T00:00:00.000Z\"},"
                + "{\"id\":\"g2\",\"profile\":{\"name\":\"Everyone\"},\"type\":\"BUILT_IN\"}]");
        Drained drained = drain(connect(List.of()), "groups", null, false);
        assertThat(drained.rows()).hasSize(2);
        assertThat(((ObservedGroupRow) drained.rows().get(0)).group().displayName()).isEqualTo("Platform");
        assertThat(((ObservedGroupRow) drained.rows().get(0)).group().active()).isTrue();
    }

    @Test
    void aGroupScopeLimitsGroupsAndMembershipsToTheListedIds() {
        org(ORG + "/api/v1/groups?limit=200", "[{\"id\":\"g1\",\"profile\":{\"name\":\"One\"}},{\"id\":\"g2\",\"profile\":{\"name\":\"Two\"}}]");
        assertThat(drain(connect(List.of("g2")), "groups", null, true).rows()).hasSize(1);
        setUp();
        org(ORG + "/api/v1/groups?limit=200", "[{\"id\":\"g1\",\"profile\":{}},{\"id\":\"g2\",\"profile\":{}}]");
        org(ORG + "/api/v1/groups/g2/users?limit=200", "[{\"id\":\"u1\"}]");
        Drained memberships = drain(connect(List.of("g2")), "memberships", null, true);
        assertThat(memberships.rows()).containsExactly(new ObservedMembershipRow("g2", "u1"));
        server.verify();
    }

    @Test
    void incrementalRefetchesOnlyChangedGroupMembers() {
        ProviderCursor done = cursor("memberships", Map.of("mode", "delta", "done", true, "since", "2026-11-20T00:00:00.000Z", "started", "2026-11-20T00:05:00.000Z"));
        String groups = "[{\"id\":\"old\",\"lastMembershipUpdated\":\"2026-11-19T00:00:00.000Z\"},"
                + "{\"id\":\"changed\",\"lastMembershipUpdated\":\"2026-11-23T00:00:00.000Z\"},{\"id\":\"unknown\"},"
                + "{\"id\":\"everyone\",\"type\":\"BUILT_IN\",\"lastMembershipUpdated\":\"2026-11-23T00:00:00.000Z\"}]";
        org(ORG + "/api/v1/groups?limit=200", groups);
        org(ORG + "/api/v1/groups/changed/users?limit=200", "[{\"id\":\"u1\"},{\"id\":\"u2\"}]");
        org(ORG + "/api/v1/groups/unknown/users?limit=200", "[{\"id\":\"u3\"}]");

        Drained incremental = drain(connect(List.of()), "memberships", done, false);

        assertThat(incremental.rows()).containsExactly(new ObservedMembershipRow("changed", "u1"), new ObservedMembershipRow("changed", "u2"),
                new ObservedMembershipRow("unknown", "u3"));
        assertThat(incremental.last().last()).isTrue();
        server.verify(); // no request for "old" or the built-in group

        setUp();
        org(ORG + "/api/v1/groups?limit=200", groups);
        for (String group : List.of("old", "changed", "unknown")) org(ORG + "/api/v1/groups/" + group + "/users?limit=200", "[{\"id\":\"u1\"}]");
        Drained complete = drain(connect(List.of()), "memberships", null, true);
        assertThat(complete.rows()).as("a complete scan reads every group").hasSize(3);
        server.verify();
    }

    @Test
    void groupMembersArePagedAndADeletedGroupIsSkipped() {
        String second = ORG + "/api/v1/groups/g1/users?after=2&limit=200";
        org(ORG + "/api/v1/groups?limit=200", "[{\"id\":\"g1\"},{\"id\":\"gone\"},{\"id\":\"g3\"}]");
        org(ORG + "/api/v1/groups/g1/users?limit=200", "[{\"id\":\"u1\"}]", "<" + second + ">; rel=\"next\"");
        org(second, "[{\"id\":\"u2\"}]");
        server.expect(once(), requestTo(ORG + "/api/v1/groups/gone/users?limit=200")).andRespond(withStatus(HttpStatus.NOT_FOUND));
        org(ORG + "/api/v1/groups/g3/users?limit=200", "[{\"id\":\"u3\"}]");
        Drained drained = drain(connect(List.of()), "memberships", null, true);
        assertThat(drained.rows()).containsExactly(new ObservedMembershipRow("g1", "u1"), new ObservedMembershipRow("g1", "u2"),
                new ObservedMembershipRow("g3", "u3"));
        server.verify();
    }

    @Test
    void aMembershipPositionIsResumedMidGroupFromItsStoredLinkAndQueue() {
        ProviderCursor mid = cursor("memberships", Map.of("mode", "scan", "done", false, "started", "2026-11-20T00:05:00.000Z", "groupsStarted", true,
                "queue", List.of("g3"), "current", "g1", "url", ORG + "/api/v1/groups/g1/users?after=2&limit=200"));
        org(ORG + "/api/v1/groups/g1/users?after=2&limit=200", "[{\"id\":\"u2\"}]");
        org(ORG + "/api/v1/groups/g3/users?limit=200", "[{\"id\":\"u3\"}]");
        Drained drained = drain(connect(List.of()), "memberships", mid, true);
        assertThat(drained.rows()).containsExactly(new ObservedMembershipRow("g1", "u2"), new ObservedMembershipRow("g3", "u3"));
        server.verify();
    }

    @Test
    void aCompleteScanNeverStartsFromAFinishedRound() {
        ProviderCursor done = cursor("users", Map.of("mode", "delta", "done", true, "since", "2026-11-20T00:00:00.000Z", "started", "2026-11-20T00:05:00.000Z"));
        org(ORG + "/api/v1/users?limit=200", "[]");
        assertThat(drain(connect(List.of()), "users", done, true).last().last()).isTrue();
        server.verify();
    }

    @Test
    void cursorsRoundTripAndUnusableOnesAreEmpty() {
        ProviderCursor mid = cursor("memberships", Map.of("mode", "scan", "done", false, "started", "2026-11-20T00:05:00.000Z", "groupsStarted", true,
                "queue", List.of("g3"), "current", "g1"));
        Map<String, Object> stored = provider.encodeCursor(mid);
        assertThat(stored).containsEntry("current", "g1").containsEntry("queue", List.of("g3"));
        assertThat(provider.decodeCursor("memberships", new ObjectMapper().valueToTree(stored))).contains(mid);
        assertThat(provider.decodeCursor("users", new ObjectMapper().valueToTree(Map.of("mode", "weird", "started", "2026-11-20T00:05:00.000Z")))).isEmpty();
        assertThat(provider.decodeCursor("users", new ObjectMapper().valueToTree(Map.of("mode", "scan", "started", "yesterday")))).isEmpty();
    }

    @Test
    void failuresCarryStableCodesAndNoSecrets() {
        server.expect(once(), requestTo(ORG + "/api/v1/users?limit=200")).andRespond(withStatus(HttpStatus.FORBIDDEN));
        assertThatThrownBy(() -> provider.fetch(connect(List.of()), "users", null, false)).isInstanceOfSatisfying(ProviderFailure.class, failure -> {
            assertThat(failure.code()).isEqualTo("FORBIDDEN");
            assertThat(failure.getMessage()).contains("okta.users.read").doesNotContain("ssws-secret");
        });
    }

    @Test
    void aConnectionWithoutUsableCredentialsFailsCleanly() {
        when(sources.providerConnection(sourceId)).thenReturn(new Connection(Map.of(), Map.of("orgUrl", ORG)));
        assertThatThrownBy(() -> provider.connect(sourceId)).isInstanceOfSatisfying(ProviderFailure.class, f -> assertThat(f.code()).isEqualTo("UNAUTHORIZED"));
        when(sources.providerConnection(sourceId)).thenReturn(new Connection(Map.of("privateKeyPem", "k"), Map.of("orgUrl", ORG)));
        assertThatThrownBy(() -> provider.connect(sourceId)).isInstanceOf(ProviderFailure.class);
        assertThat(connect(List.of()).toString()).isEqualTo("Connection[redacted]");
    }

    @Test
    void nowIsRecordedAsTheRoundStartInTheFirstCursor() {
        org(ORG + "/api/v1/groups?limit=200", "[{\"id\":\"g1\",\"profile\":{}}]", "<" + ORG + "/api/v1/groups?after=2&limit=200>; rel=\"next\"");
        Page first = provider.fetch(connect(List.of()), "groups", null, true);
        assertThat(first.last()).isFalse();
        assertThat(provider.encodeCursor(first.next())).containsEntry("started", NOW_ISO).containsEntry("mode", "scan");
    }

    private ProviderCursor cursor(String table, Map<String, Object> state) {
        Map<String, Object> full = new java.util.LinkedHashMap<>(Map.of("mode", "scan", "done", false, "groupsStarted", false));
        full.putAll(state);
        return provider.decodeCursor(table, new ObjectMapper().valueToTree(full)).orElseThrow();
    }
}
