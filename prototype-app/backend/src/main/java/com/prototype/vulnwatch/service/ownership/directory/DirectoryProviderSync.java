package com.prototype.vulnwatch.service.ownership.directory;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.DirectoryThrottleTally;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantDataCipher;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import com.prototype.vulnwatch.service.ownership.DirectoryImportService;
import com.prototype.vulnwatch.service.ownership.DirectoryImportService.ProviderRunCounts;
import com.prototype.vulnwatch.service.ownership.DirectoryImportService.ProviderRunStart;
import com.prototype.vulnwatch.service.ownership.DirectoryService;
import com.prototype.vulnwatch.service.ownership.DirectoryService.IdentityObservation;
import com.prototype.vulnwatch.service.ownership.DirectoryService.RowChange;
import com.prototype.vulnwatch.service.ownership.GroupTeamMappingService;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipEvents;
import com.prototype.vulnwatch.service.ownership.OwnershipReviewService;
import com.prototype.vulnwatch.service.ownership.OwnershipSourcePolicy;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Connection;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedGroupRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedMembershipRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedUserRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Page;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderCursor;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderFailure;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.RowKind;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * The provider-neutral directory sync engine (Phase 0B contract §1.3, §1.5, §1.7), moved out of the ServiceNow sync so
 * ServiceNow, Entra ID and Okta share one set of rules. Every run is one {@code identity_import_run} of kind
 * {@code PROVIDER_SYNC}, which is also the job record a crashed worker leaves behind; the next claim ends a stale one
 * as FAILED.
 *
 * <p>Tables are synced in the provider's order, so later tables see this run's links. For each table a read-only pass
 * counts the changes the run proposes and applies {@link OwnershipSourcePolicy#anomalous}; a table that trips it
 * writes nothing, raises a {@code PRODUCER_ANOMALY} review item and pauses the source at the end of the run. Resuming
 * is the approval: the next run skips the check for that table. Otherwise a second pass applies the rows, one
 * transaction per row, and stores the table's cursor after each page's rows are applied. Incremental runs start at the
 * stored cursor and never deactivate. Only a complete scan that read every table without an error marks absent rows
 * inactive or removed, and only for row kinds whose tables were not held by an anomaly.
 *
 * <p>The second pass re-fetches from the stored cursor and does not assume the provider's pages are stable between the
 * passes. When its rows differ from the counting pass, the page is applied as fetched in the second pass; the first
 * pass's anomaly count still decides whether the table is applied at all.
 *
 * <p>Every transaction selects the tenant first and opens inside it ({@link TenantWorkRunner}); no transaction is held
 * across an HTTP call. Credentials exist decrypted only inside the run's {@link Connection}. Logs and run summaries
 * carry IDs and failure codes only.
 */
@Component
public class DirectoryProviderSync {

    public record RunResult(UUID runId, String state, boolean complete, ProviderRunCounts counts, List<String> anomalyTables) { }

    public static final Duration COMPLETE_EVERY = Duration.ofDays(7);
    static final int FAILURES_FOR_ERROR = 3;
    static final String REVIEW_ANOMALY = "PRODUCER_ANOMALY";
    private static final Duration STALE_MARGIN = Duration.ofMinutes(30);
    private static final Logger LOG = LoggerFactory.getLogger(DirectoryProviderSync.class);

    /** Ends a run early: CANCELLED when the source stopped, FAILED when the run ran out of time. */
    private static final class RunStopped extends RuntimeException {
        private final String state;

        RunStopped(String state, String code) {
            super(code, null, false, false);
            this.state = state;
        }
    }

    /** A page said the provider's incremental state is gone; the run restarts as a complete scan. */
    private static final class ResetRequested extends RuntimeException {
        ResetRequested() {
            super("RESET_REQUIRED", null, false, false);
        }
    }

    private record PendingManager(String managerExternalId, boolean countedUnchanged) { }

    private static final class Run {
        final Tenant tenant;
        final UUID sourceId;
        final ProviderRunStart start;
        final Instant deadline;
        final DirectoryProviderClient provider;
        final Map<String, ProviderCursor> cursors = new LinkedHashMap<>();
        final List<String> anomalyTables = new ArrayList<>();
        Connection connection;
        /** True for a complete scan: queued or due as one, or promoted from an incremental run by a provider reset. */
        boolean complete;
        /** Tables whose anomaly hold an admin approved by resuming; fixed for the run. */
        final Set<String> approved;
        /** Tables that skip the counting pass; emptied when the run is promoted to a complete scan. */
        final Set<String> exempt;
        int total;
        int created;
        int updated;
        int unchanged;
        int rejected;
        int deactivated;
        int membershipChanges;
        final Instant startedAt = Instant.now();

        Run(Tenant tenant, UUID sourceId, ProviderRunStart start, Instant deadline, DirectoryProviderClient provider) {
            this.tenant = tenant;
            this.sourceId = sourceId;
            this.start = start;
            this.deadline = deadline;
            this.provider = provider;
            this.complete = start.complete();
            this.approved = Set.copyOf(start.exemptTables());
            this.exempt = new HashSet<>(start.exemptTables());
        }

        ProviderRunCounts counts() {
            return new ProviderRunCounts(total, created, updated, unchanged, rejected);
        }
    }

    private final TenantWorkRunner runner;
    private final JdbcTemplate jdbc;
    private final DirectoryService directory;
    private final DirectoryImportService runs;
    private final OwnershipClaimService claims;
    private final OwnershipReviewService reviews;
    private final TenantDataCipher cipher;
    private final AuditEventService audit;
    private final ObjectMapper json;
    private final GroupTeamMappingService mappings;
    private final DirectorySyncMetrics metrics;

    public DirectoryProviderSync(TenantWorkRunner runner, JdbcTemplate jdbc, DirectoryService directory, DirectoryImportService runs,
                                 OwnershipClaimService claims, OwnershipReviewService reviews, TenantDataCipher cipher,
                                 AuditEventService audit, ObjectMapper json, GroupTeamMappingService mappings) {
        this(runner, jdbc, directory, runs, claims, reviews, cipher, audit, json, mappings, DirectorySyncMetrics.none());
    }

    @Autowired
    public DirectoryProviderSync(TenantWorkRunner runner, JdbcTemplate jdbc, DirectoryService directory, DirectoryImportService runs,
                                 OwnershipClaimService claims, OwnershipReviewService reviews, TenantDataCipher cipher,
                                 AuditEventService audit, ObjectMapper json, GroupTeamMappingService mappings, DirectorySyncMetrics metrics) {
        this.runner = runner;
        this.jdbc = jdbc;
        this.directory = directory;
        this.runs = runs;
        this.claims = claims;
        this.reviews = reviews;
        this.cipher = cipher;
        this.audit = audit;
        this.json = json;
        this.mappings = mappings;
        this.metrics = metrics;
    }

    /** Fails closed: a directory run never starts without an explicit tenant, so it cannot touch an unscoped schema. */
    public static void requireExplicitTenant(Tenant tenant) {
        if (tenant == null || tenant.getId() == null) throw new IllegalStateException("Directory sync requires an explicit tenant context");
    }

    /** The cursor age of one kind: seconds since the stalest enabled source last succeeded, and how far past its freshness SLO. */
    public record CursorAge(long ageSeconds, long overSloSeconds) { }

    /** The freshness SLO is the source's schedule plus this margin (MVP §13: 95% of changes within schedule + 15 minutes). */
    public static final Duration FRESHNESS_MARGIN = Duration.ofMinutes(15);

    /**
     * Per kind, the stalest enabled source in the tenant: seconds since its last successful run (a source that never
     * succeeded counts from its creation), and the seconds by which that exceeds its own schedule plus
     * {@link #FRESHNESS_MARGIN}, zero while within it. Read-only; carries numbers only.
     */
    public Map<String, CursorAge> cursorAgesSeconds(Tenant tenant) {
        requireExplicitTenant(tenant);
        return runner.runScoped(tenant, () -> {
            Map<String, CursorAge> ages = new LinkedHashMap<>();
            jdbc.query("""
                    SELECT kind, schedule, extract(epoch FROM now() - COALESCE(last_success_at, created_at))::bigint AS age
                      FROM identity_source WHERE state = 'ENABLED' AND kind IN ('SERVICENOW','ENTRA','OKTA')
                    """, rs -> {
                long age = rs.getLong("age");
                long over = Math.max(0, age - schedule(rs.getString("schedule")).plus(FRESHNESS_MARGIN).toSeconds());
                ages.merge(rs.getString("kind"), new CursorAge(age, over),
                        (x, y) -> new CursorAge(Math.max(x.ageSeconds(), y.ageSeconds()), Math.max(x.overSloSeconds(), y.overSloSeconds())));
            });
            return ages;
        });
    }

    /** Runs each of the tenant's enabled sources of the provider's kind that has a queued or due run. */
    public List<RunResult> runForTenant(Tenant tenant, DirectoryProviderClient provider, boolean enabled, Duration maxRunDuration) {
        requireExplicitTenant(tenant);
        String kind = provider.kind();
        List<UUID> enabledSources = runner.runScoped(tenant, () -> {
            if (!cipher.readiness(tenant.getId()).ready() || claims.sourcePaused(kind)) return List.<UUID>of();
            return jdbc.queryForList("SELECT id FROM identity_source WHERE kind = ? AND state = 'ENABLED' ORDER BY created_at", UUID.class, kind);
        });
        List<RunResult> results = new ArrayList<>();
        for (UUID sourceId : enabledSources) {
            try {
                runSource(tenant, sourceId, provider, enabled, maxRunDuration).ifPresent(results::add);
            } catch (RuntimeException ex) {
                LOG.warn("{} directory sync of source {} failed: {}", provider.displayName(), sourceId, ex.getClass().getSimpleName());
            }
        }
        return results;
    }

    /** Claims and executes at most one run of {@code sourceId}; empty when nothing is queued or due, or another run holds it. */
    public Optional<RunResult> runSource(Tenant tenant, UUID sourceId, DirectoryProviderClient provider, boolean enabled, Duration maxRunDuration) {
        requireExplicitTenant(tenant);
        String kind = provider.kind();
        Optional<ProviderRunStart> claimed = runner.runScoped(tenant, () -> {
            if (!enabled || !cipher.readiness(tenant.getId()).ready() || claims.sourcePaused(kind)) return Optional.<ProviderRunStart>empty();
            List<Map<String, Object>> source = jdbc.queryForList("SELECT state, schedule FROM identity_source WHERE id = ? AND kind = ?", sourceId, kind);
            if (source.isEmpty() || !"ENABLED".equals(source.get(0).get("state"))) return Optional.<ProviderRunStart>empty();
            return runs.claimProviderRun(sourceId, schedule((String) source.get(0).get("schedule")), COMPLETE_EVERY,
                    maxRunDuration.plus(STALE_MARGIN), provider.actor());
        });
        return claimed.map(start -> execute(tenant, sourceId, start, provider, maxRunDuration));
    }

    private RunResult execute(Tenant tenant, UUID sourceId, ProviderRunStart start, DirectoryProviderClient provider, Duration maxRunDuration) {
        Run run = new Run(tenant, sourceId, start, Instant.now().plus(maxRunDuration), provider);
        String state;
        String error = null;
        DirectoryThrottleTally.begin();
        try {
            run.connection = runner.runScoped(tenant, () -> provider.connect(sourceId));
            run.cursors.putAll(runner.runScoped(tenant, () -> storedCursors(run)));
            try {
                for (String table : provider.tables()) syncTable(run, table);
            } catch (ResetRequested reset) {
                restartAsCompleteScan(run);
                for (String table : provider.tables()) syncTable(run, table);
            }
            if (run.complete) reconcileAbsent(run);
            state = run.anomalyTables.isEmpty() ? "APPLIED" : "PARTIAL";
        } catch (RunStopped stopped) {
            state = stopped.state;
            error = stopped.getMessage();
        } catch (ProviderFailure failure) {
            state = "FAILED";
            error = failure.code() + ": " + failure.getMessage();
        } catch (RuntimeException failure) {
            state = "FAILED";
            error = "SYNC_ERROR: " + failure.getClass().getSimpleName();
            LOG.warn("{} directory sync run {} failed: {}", provider.displayName(), start.runId(), failure.getClass().getName());
        }
        DirectoryThrottleTally.Totals throttling = DirectoryThrottleTally.end();
        finish(run, state, error);
        recordMetrics(run, state, throttling);
        return new RunResult(start.runId(), state, run.complete, run.counts(), List.copyOf(run.anomalyTables));
    }

    /**
     * A provider lost its incremental state (Graph answering 410, for example). Discards the run's partial delta state,
     * stored cursors included, and reads every table again from the start in this same run. Deactivation stays deferred:
     * {@link #reconcileAbsent} runs only after that scan read every table without a page error. A second reset during
     * the scan is a page error ({@code RESET_REQUIRED}), so the run fails rather than looping.
     */
    private void restartAsCompleteScan(Run run) {
        run.complete = true;
        run.cursors.clear();
        // The approval covered an incremental run, not a complete scan's deactivations: every table is counted again.
        run.exempt.clear();
        List<String> held = List.copyOf(run.anomalyTables);
        run.anomalyTables.clear();
        run.total = 0;
        run.created = 0;
        run.updated = 0;
        run.unchanged = 0;
        run.rejected = 0;
        run.deactivated = 0;
        run.membershipChanges = 0;
        runner.runScoped(run.tenant, () -> {
            directory.advanceSyncCursor(run.sourceId, cursorJson(run));
            runs.markProviderRunComplete(run.start.runId());
            for (String table : held) {
                reviews.closeOpen(anomalyKey(run.sourceId, table), "RESOLVED", "Superseded: the run restarted as a complete scan", run.start.actor());
            }
        });
    }

    // ----- tables -------------------------------------------------------------------------------------------

    private void syncTable(Run run, String table) {
        ProviderCursor from = run.complete ? null : run.cursors.get(table);
        boolean exempt = run.exempt.contains(table);
        if (!exempt) {
            Set<UUID> seenActive = new HashSet<>();
            long[] planned = new long[2];
            forEachPage(run, table, from, page -> runner.runScoped(run.tenant, () -> {
                for (ObservedRow row : page.rows()) {
                    RowChange change = plan(run, row, seenActive);
                    if (change == RowChange.CREATED) planned[0]++;
                    else if (change == RowChange.UPDATED) planned[1]++;
                }
            }));
            long active = runner.runScoped(run.tenant, () -> activeRows(run, table));
            long absent = run.complete ? Math.max(0, active - seenActive.size()) : 0;
            if (OwnershipSourcePolicy.anomalous(planned[1] + absent, planned[0], active, run.start.baseline())) {
                hold(run, table, planned[0], planned[1], absent, active);
                return;
            }
        }
        Map<UUID, PendingManager> pendingManagers = new LinkedHashMap<>();
        forEachPage(run, table, from, page -> {
            for (ObservedRow row : page.rows()) apply(run, row, pendingManagers);
            ProviderCursor next = page.next();
            if (next != null && run.provider.advances(next, run.cursors.get(table))) {
                run.cursors.put(table, next);
                String cursor = cursorJson(run);
                runner.runScoped(run.tenant, () -> directory.advanceSyncCursor(run.sourceId, cursor));
            }
        });
        if (run.provider.emits(table).contains(RowKind.USER)) resolvePendingManagers(run, pendingManagers);
        if (run.approved.contains(table)) {
            runner.runScoped(run.tenant, () -> reviews.closeOpen(anomalyKey(run.sourceId, table), "RESOLVED",
                    "Approved by resuming the source", run.start.actor()));
        }
    }

    /** The anomaly gate's denominator: this source's active rows of every kind the table emits. */
    private long activeRows(Run run, String table) {
        long active = 0;
        for (RowKind kind : run.provider.emits(table)) active += directory.activeSourceRows(run.sourceId, directoryTable(kind));
        return active;
    }

    /** The table name {@link DirectoryService#activeSourceRows} counts each kind under. */
    private static String directoryTable(RowKind kind) {
        return switch (kind) {
            case USER -> "sys_user";
            case GROUP -> "sys_user_group";
            case MEMBERSHIP -> "sys_user_grmember";
        };
    }

    private void forEachPage(Run run, String table, ProviderCursor from, Consumer<Page> work) {
        ProviderCursor after = from;
        run.provider.beginPass(run.connection);
        while (true) {
            checkStillRunning(run);
            Page page = run.provider.fetch(run.connection, table, after, run.complete);
            if (page.resetRequired()) {
                if (run.complete) throw new ProviderFailure("RESET_REQUIRED", "The provider asked for another rescan during a complete scan");
                throw new ResetRequested();
            }
            work.accept(page);
            if (page.last() || page.rows().isEmpty()) return;
            after = page.next();
        }
    }

    private void checkStillRunning(Run run) {
        if (Instant.now().isAfter(run.deadline)) throw new RunStopped("FAILED", "RUN_TIMEOUT");
        String stop = runner.runScoped(run.tenant, () -> {
            if (claims.sourcePaused(run.provider.kind())) return "KILL_SWITCH";
            List<String> state = jdbc.queryForList("SELECT state FROM identity_source WHERE id = ?", String.class, run.sourceId);
            return state.isEmpty() || !"ENABLED".equals(state.get(0)) ? "SOURCE_NOT_ENABLED" : null;
        });
        if (stop != null) throw new RunStopped("CANCELLED", stop);
    }

    private RowChange plan(Run run, ObservedRow row, Set<UUID> seenActive) {
        try {
            if (row instanceof ObservedUserRow user) return directory.planIdentity(user.identity(), seenActive);
            if (row instanceof ObservedGroupRow group) return directory.planGroup(group.group(), seenActive);
            ObservedMembershipRow member = (ObservedMembershipRow) row;
            if (member.groupExternalId() == null || member.userExternalId() == null) return null;
            return directory.planMembership(run.sourceId, member.groupExternalId(), member.userExternalId(), seenActive);
        } catch (ResponseStatusException invalid) {
            if (invalid.getStatusCode().is5xxServerError()) throw invalid;
            return null;
        }
    }

    /** One row in its own transaction, so a row the directory refuses is counted as rejected without undoing the others. */
    private void apply(Run run, ObservedRow row, Map<UUID, PendingManager> pendingManagers) {
        run.total++;
        RowChange change;
        try {
            change = runner.runScoped(run.tenant, () -> {
                if (row instanceof ObservedUserRow user) return applyUser(run, user, pendingManagers);
                if (row instanceof ObservedGroupRow group) return applyGroup(run, group);
                return applyMembership(run, (ObservedMembershipRow) row);
            });
        } catch (ResponseStatusException invalid) {
            if (invalid.getStatusCode().is5xxServerError()) throw invalid;
            change = null;
        }
        if (change != null && change != RowChange.UNCHANGED && row instanceof ObservedMembershipRow) run.membershipChanges++;
        if (change == null) run.rejected++;
        else if (change == RowChange.CREATED) run.created++;
        else if (change == RowChange.UPDATED) run.updated++;
        else run.unchanged++;
    }

    private RowChange applyUser(Run run, ObservedUserRow row, Map<UUID, PendingManager> pendingManagers) {
        IdentityObservation observed = directory.observeIdentity(row.identity(), run.start.runId(), run.start.actor());
        RowChange change = observed.change();
        if (observed.userId() == null) return change;
        String managerRef = row.managerExternalId();
        Optional<UUID> manager = managerRef == null ? Optional.empty() : directory.userIdByExternalId(run.sourceId, managerRef);
        if (managerRef != null && manager.isEmpty()) {
            // The manager may appear later in this run; otherwise the next run that reads this row retries.
            pendingManagers.put(observed.userId(), new PendingManager(managerRef, change == RowChange.UNCHANGED));
            return change;
        }
        boolean managerChanged = directory.setSourceManager(observed.userId(), manager.orElse(null), run.sourceId, run.start.actor());
        return managerChanged && change == RowChange.UNCHANGED ? RowChange.UPDATED : change;
    }

    /** §1.8: a group whose name exactly equals a team name or alias gets a SUGGESTED mapping, never an active one. */
    private RowChange applyGroup(Run run, ObservedGroupRow row) {
        DirectoryService.GroupObservation observed = directory.observeGroup(row.group(), run.start.runId(), run.start.actor());
        if (row.group().displayName() != null) mappings.suggest(observed.externalGroupId(), row.group().displayName(), run.provider.actor());
        return observed.change();
    }

    /** A membership whose person or group is not linked yet is rejected and retried when the row is read again. */
    private RowChange applyMembership(Run run, ObservedMembershipRow row) {
        if (row.groupExternalId() == null || row.userExternalId() == null) return null;
        Optional<UUID> group = directory.groupIdByExternalId(run.sourceId, row.groupExternalId());
        Optional<UUID> user = directory.userIdByExternalId(run.sourceId, row.userExternalId());
        if (group.isEmpty() || user.isEmpty()) return null;
        return directory.observeMembership(group.get(), user.get(), run.sourceId, run.start.runId());
    }

    private void resolvePendingManagers(Run run, Map<UUID, PendingManager> pending) {
        for (Map.Entry<UUID, PendingManager> entry : pending.entrySet()) {
            boolean changed;
            try {
                changed = runner.runScoped(run.tenant, () -> directory.userIdByExternalId(run.sourceId, entry.getValue().managerExternalId())
                        .map(manager -> directory.setSourceManager(entry.getKey(), manager, run.sourceId, run.start.actor())).orElse(false));
            } catch (ResponseStatusException invalid) {
                if (invalid.getStatusCode().is5xxServerError()) throw invalid;
                changed = false;
            }
            if (changed && entry.getValue().countedUnchanged()) {
                run.unchanged--;
                run.updated++;
            }
        }
    }

    /** True when no table that emits {@code kind} was held by an anomaly, and some table does emit it. */
    private boolean reconciles(Run run, RowKind kind) {
        boolean emitted = false;
        for (String table : run.provider.tables()) {
            if (!run.provider.emits(table).contains(kind)) continue;
            if (run.anomalyTables.contains(table)) return false;
            emitted = true;
        }
        return emitted;
    }

    /** Complete scans only, after every table was read without an error. Tables held by an anomaly are left alone. */
    private void reconcileAbsent(Run run) {
        UUID runId = run.start.runId();
        if (reconciles(run, RowKind.USER)) {
            int identities = runner.runScoped(run.tenant, () -> directory.deactivateAbsentIdentities(run.sourceId, runId));
            int people = runner.runScoped(run.tenant, () -> directory.deactivateSourcePeople(run.sourceId, runId));
            run.updated += identities + people;
            run.deactivated += identities + people;
        }
        if (reconciles(run, RowKind.GROUP)) {
            int groups = runner.runScoped(run.tenant, () -> directory.deactivateAbsentGroups(run.sourceId, runId));
            run.updated += groups;
            run.deactivated += groups;
        }
        if (reconciles(run, RowKind.MEMBERSHIP)) {
            int removed = runner.runScoped(run.tenant, () -> directory.removeAbsentMemberships(run.sourceId, runId));
            run.updated += removed;
            run.membershipChanges += removed;
        }
    }

    /** Per tenant and kind: numbers only. The run's own counts are the source, so a metric can never disagree with its run row. */
    private void recordMetrics(Run run, String state, DirectoryThrottleTally.Totals throttling) {
        try {
            metrics.recordRun(run.tenant.getId(), run.provider.kind(), state, Duration.between(run.startedAt, Instant.now()),
                    new DirectorySyncMetrics.RunFigures(run.total, run.created, run.updated, run.deactivated, run.rejected,
                            run.membershipChanges, throttling.throttles(), throttling.retryAfterSeconds()));
        } catch (RuntimeException ignored) {
            // Metrics never fail a run.
        }
    }

    private void hold(Run run, String table, long creates, long updates, long deactivations, long active) {
        run.anomalyTables.add(table);
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("sourceId", run.sourceId.toString());
        details.put("runId", run.start.runId().toString());
        details.put("table", table);
        details.put("wouldCreate", creates);
        details.put("wouldUpdate", updates);
        details.put("wouldDeactivate", deactivations);
        details.put("activeRows", active);
        details.put("baselineLoad", run.start.baseline());
        details.put("minChanges", OwnershipSourcePolicy.ANOMALY_MIN_CHANGES);
        details.put("fraction", OwnershipSourcePolicy.ANOMALY_FRACTION);
        details.put("absoluteChanges", OwnershipSourcePolicy.ANOMALY_ABSOLUTE_CHANGES);
        runner.runScoped(run.tenant, () -> reviews.raise(REVIEW_ANOMALY, anomalyKey(run.sourceId, table), null, run.provider.kind(), details));
    }

    private void finish(Run run, String state, String error) {
        UUID sourceId = run.sourceId;
        String kind = run.provider.kind();
        Map<String, Object> cursorEnd = new LinkedHashMap<>();
        cursorEnd.put("tables", cursorMap(run));
        cursorEnd.put("anomalyTables", List.copyOf(run.anomalyTables));
        runner.runScoped(run.tenant, () -> {
            runs.finishProviderRun(run.start.runId(), state, run.counts(), cursorEnd, error);
            switch (state) {
                case "APPLIED" -> directory.recordProviderSyncOutcome(sourceId, "HEALTHY", true, null);
                case "PARTIAL" -> {
                    directory.recordProviderSyncOutcome(sourceId, "HEALTHY", false, "ANOMALY_PAUSED: " + String.join(", ", run.anomalyTables));
                    directory.setProviderSourceState(sourceId, kind, List.of("ENABLED"), "PAUSED");
                }
                case "FAILED" -> {
                    boolean toError = runs.consecutiveProviderFailures(sourceId, FAILURES_FOR_ERROR) >= FAILURES_FOR_ERROR;
                    directory.recordProviderSyncOutcome(sourceId, toError ? "FAILING" : "DEGRADED", false, error);
                    if (toError) directory.setProviderSourceState(sourceId, kind, List.of("ENABLED"), "ERROR");
                }
                default -> { }
            }
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("runId", run.start.runId().toString());
            details.put("state", state);
            details.put("complete", run.complete);
            details.put("created", run.created);
            details.put("updated", run.updated);
            details.put("rejected", run.rejected);
            details.put("anomalyTables", List.copyOf(run.anomalyTables));
            audit.record("ownership.identity_source.synced", "identity_source", sourceId.toString(), OwnershipEvents.json(details),
                    "APPLIED".equals(state) ? "SUCCESS" : "FAILURE");
        });
    }

    // ----- cursors ------------------------------------------------------------------------------------------

    public static String anomalyKey(UUID sourceId, String table) {
        return "PRODUCER_ANOMALY|identity-source|" + sourceId + "|" + table;
    }

    private Map<String, ProviderCursor> storedCursors(Run run) {
        List<String> rows = jdbc.queryForList("SELECT sync_cursor FROM identity_source WHERE id = ?", String.class, run.sourceId);
        String stored = rows.isEmpty() ? null : rows.get(0); // the list holds a null before the first run
        Map<String, ProviderCursor> cursors = new LinkedHashMap<>();
        if (stored == null || stored.isBlank()) return cursors;
        try {
            JsonNode root = json.readTree(stored);
            for (String table : run.provider.tables()) {
                JsonNode entry = root.path(table);
                if (entry.isObject()) {
                    try {
                        run.provider.decodeCursor(table, entry).ifPresent(cursor -> cursors.put(table, cursor));
                    } catch (IllegalArgumentException unusable) {
                        // An unusable cursor reads that table from the start, which is safe: observations are idempotent.
                    }
                }
            }
        } catch (JsonProcessingException unreadable) {
            return cursors;
        }
        return cursors;
    }

    private static Map<String, Object> cursorMap(Run run) {
        Map<String, Object> out = new LinkedHashMap<>();
        run.cursors.forEach((table, cursor) -> out.put(table, run.provider.encodeCursor(cursor)));
        return out;
    }

    private String cursorJson(Run run) {
        try {
            return json.writeValueAsString(cursorMap(run));
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static Duration schedule(String value) {
        try {
            return OwnershipSourcePolicy.requireValidInterval(Duration.parse(value == null ? IdentitySourceService.DEFAULT_SCHEDULE.toString() : value));
        } catch (DateTimeParseException | IllegalArgumentException invalid) {
            return IdentitySourceService.DEFAULT_SCHEDULE;
        }
    }
}
