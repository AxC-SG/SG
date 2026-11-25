package com.prototype.vulnwatch.service.ownership.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.ExpectedCount.manyTimes;
import static org.springframework.test.web.client.ExpectedCount.once;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.EntraDirectoryClient;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import com.prototype.vulnwatch.service.ownership.DirectoryService;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Connection;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedGroupRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedMembershipRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedUserRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Page;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderCursor;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderFailure;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

/** The Entra adapter over a mock Graph: row mapping, delta-only removals, cursor kinds, batching and reset. */
class EntraDirectoryProviderTest {

    private static final String TENANT = "11111111-2222-3333-4444-555555555555";
    private static final String TOKEN_URL = "https://login.microsoftonline.com/" + TENANT + "/oauth2/v2.0/token";
    private static final String GRAPH = "https://graph.microsoft.com/v1.0/";
    private static final String USERS = EntraDirectoryClient.usersStartUrl();
    private final UUID sourceId = UUID.randomUUID();
    private MockRestServiceServer server;
    private EntraDirectoryProvider provider;
    private IdentitySourceService sources;

    @BeforeEach
    void setUp() {
        RestTemplate restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).ignoreExpectOrder(true).build();
        EntraDirectoryClient client = new EntraDirectoryClient(new OutboundHttpClient(restTemplate, OutboundHostPolicy.forTests()),
                new OutboundPolicyFactory(new OutboundPolicyDefaults(0, 3, 0, 500, true, true)), new ObjectMapper());
        sources = mock(IdentitySourceService.class);
        provider = new EntraDirectoryProvider(client, sources);
        server.expect(manyTimes(), requestTo(TOKEN_URL)).andRespond(withSuccess("{\"access_token\":\"tok\"}", MediaType.APPLICATION_JSON));
    }

    private Connection connect(List<String> groupIds) {
        when(sources.providerConnection(sourceId)).thenReturn(new Connection(Map.of("clientSecret", "s3cret"),
                Map.of("directoryTenantId", TENANT, "clientId", "app", "groupIds", groupIds)));
        return provider.connect(sourceId);
    }

    private void graph(String url, String body) {
        server.expect(once(), requestTo(url)).andRespond(withSuccess(body, MediaType.APPLICATION_JSON));
    }

    @Test
    void declaresUsersAndGroupsWithGroupsEmittingMemberships() {
        assertThat(provider.kind()).isEqualTo("ENTRA");
        assertThat(provider.tables()).containsExactly("users", "groups");
        assertThat(provider.emits("users")).containsExactly(DirectoryProviderClient.RowKind.USER);
        assertThat(provider.emits("groups")).containsExactlyInAnyOrder(DirectoryProviderClient.RowKind.GROUP, DirectoryProviderClient.RowKind.MEMBERSHIP);
    }

    @Test
    void mapsUsersAndTreatsADisabledAccountAsInactive() {
        graph(USERS, "{\"value\":[{\"id\":\"u1\",\"displayName\":\"Ada Lovelace\",\"mail\":\"ada@example.test\",\"userPrincipalName\":\"ada@corp.test\","
                + "\"employeeId\":\"E1\",\"accountEnabled\":true},{\"id\":\"u2\",\"givenName\":\"Bob\",\"surname\":\"Ray\",\"accountEnabled\":false},"
                + "{\"id\":\"u3\"}],\"@odata.deltaLink\":\"" + GRAPH + "users/delta?$deltatoken=d1\"}");
        Page page = provider.fetch(connect(List.of()), "users", null, true);
        assertThat(page.last()).isTrue();
        assertThat(page.resetRequired()).isFalse();
        List<ObservedUserRow> users = page.rows().stream().map(ObservedUserRow.class::cast).toList();
        assertThat(users.get(0).identity().displayName()).isEqualTo("Ada Lovelace");
        assertThat(users.get(0).identity().email()).isEqualTo("ada@example.test");
        assertThat(users.get(0).identity().username()).isEqualTo("ada@corp.test");
        assertThat(users.get(0).identity().employeeNumber()).isEqualTo("E1");
        assertThat(users.get(0).identity().active()).isTrue();
        assertThat(users.get(1).identity().displayName()).isEqualTo("Bob Ray");
        assertThat(users.get(1).identity().active()).isFalse();
        assertThat(users.get(2).identity().active()).as("a missing accountEnabled is not inactive").isTrue();
        assertThat(provider.encodeCursor(page.next())).containsEntry("mode", "delta").containsEntry("done", true);
    }

    @Test
    void aPartialDeltaRowMarksOnlyTheFieldsItCarries() {
        graph(USERS, "{\"value\":[{\"id\":\"u1\",\"department\":\"Platform\"},{\"id\":\"u2\",\"displayName\":\"Bob\",\"mail\":null,"
                + "\"accountEnabled\":false}],\"@odata.deltaLink\":\"" + GRAPH + "users/delta?$deltatoken=d1\"}");
        graph(GRAPH + "groups/delta?$select=id,displayName,members", "{\"value\":[{\"id\":\"g1\",\"members@delta\":[]}],"
                + "\"@odata.deltaLink\":\"" + GRAPH + "groups/delta?$deltatoken=d2\"}");
        Connection connection = connect(List.of());
        List<ObservedUserRow> users = provider.fetch(connection, "users", null, false).rows().stream().map(ObservedUserRow.class::cast).toList();
        var partial = users.get(0).identity();
        assertThat(partial.present()).as("only the id arrived, so no field is present").isEmpty();
        assertThat(partial.email()).isNull();
        var full = users.get(1).identity();
        assertThat(full.present()).as("an explicit null mail is present: it clears the email")
                .containsExactlyInAnyOrder(DirectoryService.IdentityField.DISPLAY_NAME, DirectoryService.IdentityField.EMAIL,
                        DirectoryService.IdentityField.ACTIVE);
        assertThat(full.active()).isFalse();
        var group = ((ObservedGroupRow) provider.fetch(connection, "groups", null, false).rows().get(0)).group();
        assertThat(group.has(DirectoryService.GroupField.DISPLAY_NAME)).as("a delta group without displayName keeps its stored name").isFalse();
    }

    @Test
    void removedUserIsDeltaOnlyNoDeactivation() {
        String body = "{\"value\":[{\"id\":\"gone\",\"@removed\":{\"reason\":\"deleted\"}},{\"id\":\"u1\",\"displayName\":\"Ada\"}],"
                + "\"@odata.deltaLink\":\"" + GRAPH + "users/delta?$deltatoken=d1\"}";
        graph(USERS, body);
        Page delta = provider.fetch(connect(List.of()), "users", null, false);
        assertThat(delta.rows()).as("a removal in a delta changes nothing").hasSize(1);
        assertThat(((ObservedUserRow) delta.rows().get(0)).identity().externalId()).isEqualTo("u1");

        setUp();
        graph(USERS, body);
        Page scan = provider.fetch(connect(List.of()), "users", null, true);
        assertThat(scan.rows()).hasSize(2);
        ObservedUserRow removed = (ObservedUserRow) scan.rows().get(0);
        assertThat(removed.identity().externalId()).isEqualTo("gone");
        assertThat(removed.identity().active()).isFalse();
    }

    @Test
    void groupsEmitMembershipsAndDeltaRemovalsAreCountedAsRejected() {
        String body = "{\"value\":[{\"id\":\"g1\",\"displayName\":\"Platform\",\"members@delta\":["
                + "{\"@odata.type\":\"#microsoft.graph.user\",\"id\":\"u1\"},"
                + "{\"@odata.type\":\"#microsoft.graph.user\",\"id\":\"u2\",\"@removed\":{\"reason\":\"deleted\"}},"
                + "{\"@odata.type\":\"#microsoft.graph.device\",\"id\":\"d1\"}]},"
                + "{\"id\":\"g2\",\"@removed\":{\"reason\":\"deleted\"}}],\"@odata.deltaLink\":\"" + GRAPH + "groups/delta?$deltatoken=g\"}";
        String url = EntraDirectoryClient.groupsStartUrl(List.of());
        graph(url, body);
        Page delta = provider.fetch(connect(List.of()), "groups", null, false);
        assertThat(delta.rows()).hasSize(3);
        assertThat(((ObservedGroupRow) delta.rows().get(0)).group().displayName()).isEqualTo("Platform");
        assertThat(delta.rows().get(1)).isEqualTo(new ObservedMembershipRow("g1", "u1"));
        assertThat(delta.rows().get(2)).as("a delta removal is counted, not applied").isEqualTo(new ObservedMembershipRow("g1", null));

        setUp();
        graph(url, body);
        Page scan = provider.fetch(connect(List.of()), "groups", null, true);
        assertThat(scan.rows()).as("a complete scan carries removals by absence").hasSize(3);
        assertThat(scan.rows().get(1)).isEqualTo(new ObservedMembershipRow("g1", "u1"));
        ObservedGroupRow removedGroup = (ObservedGroupRow) scan.rows().get(2);
        assertThat(removedGroup.group().externalId()).isEqualTo("g2");
        assertThat(removedGroup.group().active()).isFalse();
    }

    @Test
    void emptyPagesAreFollowedSoTheEngineNeverStopsEarly() {
        String second = GRAPH + "users/delta?$skiptoken=2";
        graph(USERS, "{\"value\":[],\"@odata.nextLink\":\"" + second + "\"}");
        graph(second, "{\"value\":[{\"id\":\"u1\",\"displayName\":\"Ada\"}],\"@odata.nextLink\":\"" + GRAPH + "users/delta?$skiptoken=3\"}");
        Page page = provider.fetch(connect(List.of()), "users", null, true);
        assertThat(page.rows()).hasSize(1);
        assertThat(page.last()).isFalse();
        assertThat(provider.encodeCursor(page.next())).containsEntry("mode", "scan").containsEntry("done", false);
    }

    @Test
    void aStoredScanCursorIsContinuedAndNeverUsedAsADeltaLink() {
        String pageToken = GRAPH + "users/delta?$skiptoken=PAGE2";
        String delta = GRAPH + "users/delta?$deltatoken=FINAL";
        ProviderCursor scan = provider.decodeCursor("users", new ObjectMapper().valueToTree(Map.of("mode", "scan", "batch", 0, "done", false,
                "scope", "all", "urls", List.of(pageToken)))).orElseThrow();
        graph(pageToken, "{\"value\":[{\"id\":\"u9\",\"displayName\":\"Z\"}],\"@odata.deltaLink\":\"" + delta + "\"}");
        // An incremental run after a failed promoted scan: continue the scan from its stored page link.
        Page resumed = provider.fetch(connect(List.of()), "users", scan, false);
        assertThat(resumed.last()).isTrue();
        assertThat(provider.encodeCursor(resumed.next())).containsEntry("mode", "delta").containsEntry("done", true)
                .containsEntry("urls", List.of(delta));
        server.verify();

        // The next incremental run starts a new delta round from the delta link.
        setUp();
        graph(delta, "{\"value\":[],\"@odata.deltaLink\":\"" + GRAPH + "users/delta?$deltatoken=NEXT\"}");
        Page next = provider.fetch(connect(List.of()), "users", resumed.next(), false);
        assertThat(next.last()).isTrue();
        assertThat(provider.encodeCursor(next.next())).containsEntry("urls", List.of(GRAPH + "users/delta?$deltatoken=NEXT"));
        server.verify();
    }

    @Test
    void aCompleteScanNeverStartsFromAStoredDeltaLink() {
        String delta = GRAPH + "users/delta?$deltatoken=OLD";
        ProviderCursor stored = provider.decodeCursor("users", new ObjectMapper().valueToTree(Map.of("mode", "delta", "batch", 0, "done", true,
                "scope", "all", "urls", List.of(delta)))).orElseThrow();
        graph(USERS, "{\"value\":[],\"@odata.deltaLink\":\"" + GRAPH + "users/delta?$deltatoken=NEW\"}");
        Page page = provider.fetch(connect(List.of()), "users", stored, true);
        assertThat(provider.encodeCursor(page.next())).containsEntry("urls", List.of(GRAPH + "users/delta?$deltatoken=NEW"));
        server.verify();
    }

    @Test
    void aCursorForAnotherGroupScopeIsDiscardedAndReadsFromTheStart() {
        ProviderCursor stored = provider.decodeCursor("groups", new ObjectMapper().valueToTree(Map.of("mode", "delta", "batch", 0, "done", true,
                "scope", "deadbeef", "urls", List.of(GRAPH + "groups/delta?$deltatoken=OLD")))).orElseThrow();
        graph(EntraDirectoryClient.groupsStartUrl(List.of()), "{\"value\":[],\"@odata.deltaLink\":\"" + GRAPH + "groups/delta?$deltatoken=NEW\"}");
        assertThat(provider.fetch(connect(List.of()), "groups", stored, false).last()).isTrue();
        server.verify();
    }

    @Test
    void cursorsWithALinkOutsideGraphAreUnusable() {
        var entry = new ObjectMapper().valueToTree(Map.of("mode", "delta", "batch", 0, "done", true, "scope", "all",
                "urls", List.of("https://evil.example/delta")));
        assertThat(provider.decodeCursor("users", entry)).isEmpty();
        assertThat(provider.decodeCursor("users", new ObjectMapper().valueToTree(Map.of("mode", "weird", "batch", 0, "scope", "all",
                "urls", List.of(GRAPH + "users/delta"))))).isEmpty();
    }

    @Test
    void scopedGroupsAreReadInBatchesOfFiftyEachWithItsOwnDeltaLink() {
        List<String> ids = IntStream.range(0, 51).mapToObj(i -> UUID.nameUUIDFromBytes(("g" + i).getBytes()).toString()).toList();
        String firstDelta = GRAPH + "groups/delta?$deltatoken=B0";
        String secondDelta = GRAPH + "groups/delta?$deltatoken=B1";
        graph(EntraDirectoryClient.groupsStartUrl(ids.subList(0, 50)), "{\"value\":[{\"id\":\"g0\",\"displayName\":\"One\"}],\"@odata.deltaLink\":\"" + firstDelta + "\"}");
        graph(EntraDirectoryClient.groupsStartUrl(ids.subList(50, 51)), "{\"value\":[{\"id\":\"g50\",\"displayName\":\"Two\"}],\"@odata.deltaLink\":\"" + secondDelta + "\"}");
        Connection connection = connect(ids);
        Page first = provider.fetch(connection, "groups", null, true);
        assertThat(first.last()).isFalse();
        assertThat(provider.encodeCursor(first.next())).containsEntry("batch", 1).containsEntry("done", false);
        Page second = provider.fetch(connection, "groups", first.next(), true);
        assertThat(second.last()).isTrue();
        assertThat(provider.encodeCursor(second.next())).containsEntry("urls", List.of(firstDelta, secondDelta)).containsEntry("done", true);
        server.verify();
    }

    @Test
    void anExpiredDeltaLinkRequestsAResetInsteadOfFailing() {
        server.expect(once(), requestTo(USERS)).andRespond(withStatus(HttpStatus.GONE));
        Page page = provider.fetch(connect(List.of()), "users", null, false);
        assertThat(page.resetRequired()).isTrue();
        assertThat(page.rows()).isEmpty();
    }

    @Test
    void failuresCarryStableCodesAndNoSecrets() {
        server.expect(once(), requestTo(USERS)).andRespond(withStatus(HttpStatus.FORBIDDEN));
        assertThatThrownBy(() -> provider.fetch(connect(List.of()), "users", null, false))
                .isInstanceOfSatisfying(ProviderFailure.class, failure -> {
                    assertThat(failure.code()).isEqualTo("FORBIDDEN");
                    assertThat(failure.getMessage()).contains("User.Read.All").doesNotContain("s3cret");
                });
    }

    @Test
    void anExpiredTokenIsReplacedOnceMidRun() {
        String second = GRAPH + "users/delta?$skiptoken=2";
        graph(USERS, "{\"value\":[{\"id\":\"u1\",\"displayName\":\"A\"}],\"@odata.nextLink\":\"" + second + "\"}");
        server.expect(once(), requestTo(second)).andRespond(withStatus(HttpStatus.UNAUTHORIZED));
        graph(second, "{\"value\":[{\"id\":\"u2\",\"displayName\":\"B\"}],\"@odata.deltaLink\":\"" + GRAPH + "users/delta?$deltatoken=d\"}");
        Connection connection = connect(List.of());
        Page first = provider.fetch(connection, "users", null, true);
        Page last = provider.fetch(connection, "users", first.next(), true);
        assertThat(last.rows()).hasSize(1);
        assertThat(last.last()).isTrue();
    }

    @Test
    void aConnectionWithoutCredentialsFailsCleanly() {
        when(sources.providerConnection(sourceId)).thenReturn(new Connection(Map.of(), Map.of("directoryTenantId", TENANT, "clientId", "app")));
        assertThatThrownBy(() -> provider.connect(sourceId)).isInstanceOfSatisfying(ProviderFailure.class,
                failure -> assertThat(failure.code()).isEqualTo("UNAUTHORIZED"));
        assertThat(provider.connect(connectable()).toString()).isEqualTo("Connection[redacted]");
    }

    private UUID connectable() {
        connect(List.of());
        return sourceId;
    }
}
