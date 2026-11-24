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
    private String storedCursor;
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
            if (sql.contains("sync_cursor")) return Collections.singletonList(storedCursor);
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
        claim(complete, Set.of());
    }

    private void claim(boolean complete, Set<String> exempt) {
        when(runs.claimProviderRun(any(), any(), any(), any(), anyString()))
                .thenReturn(java.util.Optional.of(new ProviderRunStart(runId, complete, false, exempt, "system:fake")));
    }

    /** Runs {@code work} with the engine's logger muted and captured, so an expected WARN does not reach the test output. */
    private List<String> capturingEngineLog(Runnable work) {
        ch.qos.logback.classic.Logger logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(DirectoryProviderSync.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> appender = new ch.qos.logback.core.read.ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        boolean additive = logger.isAdditive();
        logger.setAdditive(false);
        try {
            work.run();
        } finally {
            logger.setAdditive(additive);
            logger.detachAppender(appender);
        }
        return appender.list.stream().map(ch.qos.logback.classic.spi.ILoggingEvent::getFormattedMessage).toList();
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

        DirectoryProviderSync.RunResult[] result = new DirectoryProviderSync.RunResult[1];
        List<String> logged = capturingEngineLog(() -> result[0] = run());

        assertThat(result[0].state()).isEqualTo("FAILED");
        assertThat(logged).singleElement().asString().contains("FAKE directory sync run").contains("ResponseStatusException");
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
        // An incremental run with a stored cursor and an approved hold on every table; the provider's delta state is gone.
        storedCursor = "{\"users\":{\"token\":\"t0\"}}";
        claim(false, Set.of("users", "groups"));
        provider.tables = List.of("users", "groups");
        provider.resetOnIncremental.add("users");
        provider.pages.put("users", List.of(new Page(List.of(user("u1")), new ProviderCursor("users", "t1"), true, false)));
        provider.pages.put("groups", List.of(new Page(List.of(group("g1")), new ProviderCursor("groups", "t1"), true, false)));

        DirectoryProviderSync.RunResult result = run();

        assertThat(result.state()).isEqualTo("APPLIED");
        assertThat(result.complete()).as("the run became a complete scan").isTrue();
        // Incremental from the stored cursor (approved: no counting pass), then pass 1 and pass 2 from the start on every table.
        assertThat(provider.fetched).containsExactly("users:false:t0", "users:true:", "users:true:", "groups:true:", "groups:true:");
        verify(directory).planIdentity(any(), any());
        verify(directory).planGroup(any(), any());
        var order = inOrder(directory, runs);
        order.verify(directory).advanceSyncCursor(sourceId, "{}");
        order.verify(runs).markProviderRunComplete(runId);
        order.verify(directory).observeIdentity(org.mockito.ArgumentMatchers.argThat(i -> "u1".equals(i.externalId())), eq(runId), anyString());
        order.verify(directory).deactivateAbsentIdentities(sourceId, runId);
        // The t0 delta state was discarded: only the rescan's own cursors were stored afterwards.
        verify(directory, never()).advanceSyncCursor(eq(sourceId), contains("t0"));
        // Counts are those of the rescan alone: 1 user and 1 group.
        verify(runs).finishProviderRun(eq(runId), eq("APPLIED"), org.mockito.ArgumentMatchers.argThat(c -> c.total() == 2), any(), any());
    }

    @Test
    void promotionRegatesApprovedTablesBeforeAnyDeactivation() {
        claim(false, Set.of("users"));
        provider.tables = List.of("users");
        provider.resetOnIncremental.add("users");
        provider.pages.put("users", List.of(new Page(List.of(), null, true, false)));
        when(directory.activeSourceRows(eq(sourceId), eq("sys_user"))).thenReturn(1000L);

        DirectoryProviderSync.RunResult result = run();

        assertThat(result.state()).isEqualTo("PARTIAL");
        assertThat(result.anomalyTables()).containsExactly("users");
        verifyNoDeactivation();
    }

    @Test
    void promotionClosesTheReviewOfAHoldRaisedBeforeTheReset() {
        claim(false);
        provider.tables = List.of("users", "groups");
        List<ObservedRow> many = new ArrayList<>();
        for (int i = 0; i < 100; i++) many.add(user("u" + i));
        provider.pages.put("users", List.of(new Page(many, new ProviderCursor("users", "t1"), true, false)));
        provider.resetOnIncremental.add("groups");
        when(directory.planIdentity(any(), any())).thenReturn(RowChange.CREATED);

        DirectoryProviderSync.RunResult result = run();

        assertThat(result.anomalyTables()).as("held once, not twice").containsExactly("users");
        var order = inOrder(reviews);
        order.verify(reviews).raise(eq("PRODUCER_ANOMALY"), contains("|users"), any(), eq("FAKE"), any());
        order.verify(reviews).closeOpen(contains("|users"), eq("RESOLVED"), contains("Superseded"), anyString());
        order.verify(reviews).raise(eq("PRODUCER_ANOMALY"), contains("|users"), any(), eq("FAKE"), any());
    }

    @Test
    void aResetDuringACompleteScanFailsTheRun() {
        claim(true);
        provider.tables = List.of("users");
        provider.resetAlways.add("users");
        assertThat(run().state()).isEqualTo("FAILED");
        verify(runs).finishProviderRun(eq(runId), eq("FAILED"), any(), any(), contains("RESET_REQUIRED"));
        verifyNoDeactivation();
    }

    @Test
    void resetThenPageErrorDefersDeactivation() {
        claim(false);
        provider.tables = List.of("users");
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
        verify(runs).finishProviderRun(eq(runId), eq("FAILED"), any(), any(), eq("UNAVAILABLE: provider down"));
        assertThatThrownBy(() -> provider.fetch(null, "users", null, false)).isInstanceOf(ProviderFailure.class);
    }

    /** A provider that serves canned pages by the cursor it is asked to continue from; page {@code i} follows token {@code t(i-1)}. */
    private static final class FakeProvider implements DirectoryProviderClient {
        List<String> tables = List.of();
        final Map<String, List<Page>> pages = new HashMap<>();
        final List<String> fetched = new ArrayList<>();
        String failOn;
        String failOnComplete;
        final Set<String> resetAlways = new java.util.HashSet<>();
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
            if (resetAlways.contains(table)) return new Page(List.<ObservedRow>of(), null, false, true);
            if (!complete && resetOnIncremental.remove(table)) return new Page(List.<ObservedRow>of(), null, false, true);
            List<Page> list = pages.getOrDefault(table, List.of());
            int index = from == null ? 0 : Integer.parseInt(from.token().substring(1));
            return index < list.size() ? list.get(index) : new Page(List.<ObservedRow>of(), from, true, false);
        }
    }
}
