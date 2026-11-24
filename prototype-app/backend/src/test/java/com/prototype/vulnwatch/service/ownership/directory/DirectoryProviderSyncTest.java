package com.prototype.vulnwatch.service.ownership.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantDataCipher;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import com.prototype.vulnwatch.service.ownership.DirectoryImportService;
import com.prototype.vulnwatch.service.ownership.DirectoryImportService.ProviderRunStart;
import com.prototype.vulnwatch.service.ownership.DirectoryService;
import com.prototype.vulnwatch.service.ownership.DirectoryService.GroupObservation;
import com.prototype.vulnwatch.service.ownership.DirectoryService.IdentityObservation;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedGroup;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedIdentity;
import com.prototype.vulnwatch.service.ownership.DirectoryService.RowChange;
import com.prototype.vulnwatch.service.ownership.GroupTeamMappingService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipReviewService;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Connection;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedGroupRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedUserRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Page;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderCursor;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderFailure;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.RowKind;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

/** The provider-neutral directory engine, driven by a fake provider. Collaborators are mocks; no database is involved. */
class DirectoryProviderSyncTest {

    private final UUID tenantId = UUID.randomUUID();
    private final UUID sourceId = UUID.randomUUID();
    private final UUID runId = UUID.randomUUID();

    private Tenant tenant;
    private DirectoryService directory;
    private DirectoryImportService runs;
    private OwnershipReviewService reviews;
    private DirectoryProviderSync engine;
    private FakeProvider provider;

    @BeforeEach
    void setUp() {
        tenant = mock(Tenant.class);
        when(tenant.getId()).thenReturn(tenantId);
        TenantWorkRunner runner = mock(TenantWorkRunner.class);
        when(runner.runScoped(any(Tenant.class), any(Supplier.class))).thenAnswer(call -> ((Supplier<?>) call.getArgument(1)).get());
        org.mockito.Mockito.doAnswer(call -> {
            ((Runnable) call.getArgument(1)).run();
            return null;
        }).when(runner).runScoped(any(Tenant.class), any(Runnable.class));
        JdbcTemplate jdbc = mock(JdbcTemplate.class, call -> {
            if (!call.getMethod().getName().equals("queryForList")) return null;
            String sql = call.getArgument(0);
            if (sql.contains("SELECT state, schedule")) return List.of(Map.of("state", "ENABLED"));
            if (sql.contains("SELECT state FROM")) return List.of("ENABLED");
            if (sql.contains("sync_cursor")) return Collections.singletonList(null);
            return List.of();
        });
        directory = mock(DirectoryService.class);
        runs = mock(DirectoryImportService.class);
        OwnershipClaimService claims = mock(OwnershipClaimService.class);
        reviews = mock(OwnershipReviewService.class);
        TenantDataCipher cipher = mock(TenantDataCipher.class);
        when(cipher.readiness(tenantId)).thenReturn(new TenantKeyRegistry.Readiness(true, null));
        engine = new DirectoryProviderSync(runner, jdbc, directory, runs, claims, reviews, cipher, mock(AuditEventService.class),
                new ObjectMapper(), mock(GroupTeamMappingService.class));
        provider = new FakeProvider();
        when(directory.observeIdentity(any(), any(), any()))
                .thenReturn(new IdentityObservation(UUID.randomUUID(), null, null, RowChange.CREATED));
        when(directory.observeGroup(any(), any(), any()))
                .thenReturn(new GroupObservation(UUID.randomUUID(), UUID.randomUUID(), RowChange.CREATED));
        when(directory.planIdentity(any(), any())).thenReturn(RowChange.UNCHANGED);
        when(directory.planGroup(any(), any())).thenReturn(RowChange.UNCHANGED);
    }

    private void claim(boolean complete) {
        when(runs.claimProviderRun(any(), any(), any(), any(), anyString()))
                .thenReturn(java.util.Optional.of(new ProviderRunStart(runId, complete, false, Set.of(), "system:fake")));
    }

    private DirectoryProviderSync.RunResult run() {
        return engine.runSource(tenant, sourceId, provider, true, Duration.ofHours(1)).orElseThrow();
    }

    private ObservedUserRow user(String id) {
        return new ObservedUserRow(new ObservedIdentity(sourceId, id, id, id + "@example.test", id, null, true), null);
    }

    private ObservedGroupRow group(String id) {
        return new ObservedGroupRow(new ObservedGroup(sourceId, id, id, true));
    }

    @Test
    void cursorAdvancesOnlyAfterPageCommit() {
        claim(false);
        provider.tables = List.of("users");
        provider.pages.put("users", List.of(
                new Page(List.of(user("u1")), new ProviderCursor("users", "t1"), false, false),
                new Page(List.of(user("u2")), new ProviderCursor("users", "t2"), true, false)));

        DirectoryProviderSync.RunResult result = run();

        assertThat(result.state()).isEqualTo("APPLIED");
        var order = inOrder(directory);
        order.verify(directory).observeIdentity(org.mockito.ArgumentMatchers.argThat(i -> "u1".equals(i.externalId())), eq(runId), anyString());
        order.verify(directory).advanceSyncCursor(eq(sourceId), contains("t1"));
        order.verify(directory).observeIdentity(org.mockito.ArgumentMatchers.argThat(i -> "u2".equals(i.externalId())), eq(runId), anyString());
        order.verify(directory).advanceSyncCursor(eq(sourceId), contains("t2"));
    }

    @Test
    void aPageThatFailsToApplyNeverStoresItsCursor() {
        claim(false);
        provider.tables = List.of("users");
        provider.pages.put("users", List.of(
                new Page(List.of(user("u1")), new ProviderCursor("users", "t1"), false, false),
                new Page(List.of(user("u2")), new ProviderCursor("users", "t2"), true, false)));
        when(directory.observeIdentity(org.mockito.ArgumentMatchers.argThat(i -> i != null && "u2".equals(i.externalId())), any(), any()))
                .thenThrow(new ResponseStatusException(org.springframework.http.HttpStatus.SERVICE_UNAVAILABLE));

        DirectoryProviderSync.RunResult result = run();

        assertThat(result.state()).isEqualTo("FAILED");
        verify(directory).advanceSyncCursor(eq(sourceId), contains("t1"));
        verify(directory, never()).advanceSyncCursor(eq(sourceId), contains("t2"));
    }

    @Test
    void partialScanDeactivatesNothing() {
        // An incremental run never reconciles, even when it read every page.
        claim(false);
        provider.tables = List.of("users", "groups");
        provider.pages.put("users", List.of(new Page(List.of(user("u1")), new ProviderCursor("users", "t1"), true, false)));
        provider.pages.put("groups", List.of(new Page(List.of(group("g1")), new ProviderCursor("groups", "t1"), true, false)));
        assertThat(run().state()).isEqualTo("APPLIED");
        verifyNoDeactivation();

        // A complete scan that hits a page error part-way reconciles nothing either.
        claim(true);
        provider.pages.put("groups", List.of());
        provider.failOn = "groups";
        DirectoryProviderSync.RunResult failed = run();
        assertThat(failed.state()).isEqualTo("FAILED");
        verifyNoDeactivation();
    }

    private void verifyNoDeactivation() {
        verify(directory, never()).deactivateAbsentIdentities(any(), any());
        verify(directory, never()).deactivateSourcePeople(any(), any());
        verify(directory, never()).deactivateAbsentGroups(any(), any());
        verify(directory, never()).removeAbsentMemberships(any(), any());
    }

    @Test
    void anomalyHoldsOnlyThatTable() {
        claim(true);
        provider.tables = List.of("users", "groups");
        // The directory holds 1000 active people but this complete scan returns none of them: 1000 deactivations.
        provider.pages.put("users", List.of(new Page(List.of(), null, true, false)));
        provider.pages.put("groups", List.of(new Page(List.of(group("g1")), new ProviderCursor("groups", "t1"), true, false)));
        when(directory.activeSourceRows(eq(sourceId), eq("sys_user"))).thenReturn(1000L);

        DirectoryProviderSync.RunResult result = run();

        assertThat(result.state()).isEqualTo("PARTIAL");
        assertThat(result.anomalyTables()).containsExactly("users");
        verify(reviews).raise(eq("PRODUCER_ANOMALY"), contains("|users"), any(), eq("FAKE"), any());
        verify(directory, never()).deactivateAbsentIdentities(any(), any());
        verify(directory, never()).deactivateSourcePeople(any(), any());
        verify(directory).observeGroup(any(), eq(runId), anyString());
        verify(directory).deactivateAbsentGroups(sourceId, runId);
    }

    @Test
    void resetRequiredRunsCompleteScanBeforeDeactivation() {
        // An incremental run whose delta state is gone: the provider asks for a rescan on the first page.
        claim(false);
        provider.tables = List.of("users");
        provider.resetOnIncremental.add("users");
        provider.pages.put("users", List.of(new Page(List.of(user("u1")), new ProviderCursor("users", "t1"), true, false)));

        DirectoryProviderSync.RunResult result = run();

        assertThat(result.state()).isEqualTo("APPLIED");
        assertThat(result.complete()).as("the run became a complete scan").isTrue();
        assertThat(provider.fetched).containsExactly("users:false:", "users:true:", "users:true:");
        var order = inOrder(directory);
        order.verify(directory).advanceSyncCursor(sourceId, "{}");
        order.verify(directory).observeIdentity(org.mockito.ArgumentMatchers.argThat(i -> "u1".equals(i.externalId())), eq(runId), anyString());
        order.verify(directory).deactivateAbsentIdentities(sourceId, runId);

        // The rescan itself failing on a page defers deactivation: nothing is removed.
        org.mockito.Mockito.clearInvocations(directory);
        claim(false);
        provider.fetched.clear();
        provider.resetOnIncremental.add("users");
        provider.failOnComplete = "users";
        assertThat(run().state()).isEqualTo("FAILED");
        verifyNoDeactivation();
    }

    @Test
    void aFailedProviderCallEndsTheRunWithItsCode() {
        claim(false);
        provider.tables = List.of("users");
        provider.failOn = "users";
        assertThat(run().state()).isEqualTo("FAILED");
        assertThatThrownBy(() -> provider.fetch(null, "users", null, false)).isInstanceOf(ProviderFailure.class);
    }

    /** A provider that serves canned pages by the cursor it is asked to continue from; page {@code i} follows token {@code t(i-1)}. */
    private static final class FakeProvider implements DirectoryProviderClient {
        List<String> tables = List.of();
        final Map<String, List<Page>> pages = new HashMap<>();
        final List<String> fetched = new ArrayList<>();
        String failOn;
        String failOnComplete;
        final Set<String> resetOnIncremental = new java.util.HashSet<>();

        @Override public String kind() { return "FAKE"; }
        @Override public String actor() { return "system:fake"; }
        @Override public List<String> tables() { return tables; }

        @Override
        public Set<RowKind> emits(String table) {
            return Set.of(table.equals("users") ? RowKind.USER : RowKind.GROUP);
        }

        @Override
        public Connection connect(UUID sourceId) {
            return new Connection("secret", Map.of());
        }

        @Override
        public Page fetch(Connection c, String table, ProviderCursor from, boolean complete) {
            if (table.equals(failOn)) throw new ProviderFailure("UNAVAILABLE", "provider down");
            fetched.add(table + ":" + complete + ":" + (from == null ? "" : from.token()));
            if (complete && table.equals(failOnComplete)) throw new ProviderFailure("UNAVAILABLE", "provider down");
            if (!complete && resetOnIncremental.remove(table)) return new Page(List.<ObservedRow>of(), null, false, true);
            List<Page> list = pages.getOrDefault(table, List.of());
            int index = from == null ? 0 : Integer.parseInt(from.token().substring(1));
            return index < list.size() ? list.get(index) : new Page(List.<ObservedRow>of(), from, true, false);
        }
    }
}
