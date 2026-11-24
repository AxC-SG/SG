package com.prototype.vulnwatch.service.ownership.directory;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tags;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Directory sync metrics (MVP §12 to §14, §19), per tenant and source kind. A tag is the tenant ID, the kind, or a fixed
 * outcome word, never a name, an email or a source ID, so the series carry no PII. Counters count records of each outcome
 * per run; the gauges hold the last attempt, the last success, the last duration and the cursor age (seconds since the
 * source's last successful run, and seconds past the freshness SLO; set by the scheduler on every tick). Without a registry every call does nothing.
 */
@Component
public class DirectorySyncMetrics {

    static final String PREFIX = "ownership.directory.sync.";
    static final Set<String> KINDS = Set.of("SERVICENOW", "ENTRA", "OKTA");
    static final Set<String> RUN_STATES = Set.of("APPLIED", "PARTIAL", "FAILED", "CANCELLED");
    /** The tag keys these meters may carry. */
    public static final Set<String> TAG_KEYS = Set.of("tenant", "kind", "outcome");

    /** The record outcomes: fetched is every row read; created, updated, deactivated and rejected are what happened to it. */
    public record RunFigures(int fetched, int created, int updated, int deactivated, int rejected, int membershipChanges,
                             int throttles, long retryAfterSeconds) { }

    private final MeterRegistry registry;
    private final Map<String, AtomicLong> gauges = new ConcurrentHashMap<>();

    @Autowired
    public DirectorySyncMetrics(ObjectProvider<MeterRegistry> registryProvider) {
        this.registry = registryProvider.getIfAvailable();
    }

    DirectorySyncMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    /** A metrics sink that records nothing. */
    public static DirectorySyncMetrics none() {
        return new DirectorySyncMetrics((MeterRegistry) null);
    }

    public void recordRun(UUID tenantId, String kind, String state, Duration duration, RunFigures figures) {
        if (registry == null || tenantId == null) return;
        Tags base = tags(tenantId, kind);
        registry.counter(PREFIX + "runs", base.and("outcome", bounded(state, RUN_STATES))).increment();
        record(base, "fetched", figures.fetched());
        record(base, "created", figures.created());
        record(base, "updated", figures.updated());
        record(base, "deactivated", figures.deactivated());
        record(base, "rejected", figures.rejected());
        if (figures.membershipChanges() > 0) registry.counter(PREFIX + "membership.changes", base).increment(figures.membershipChanges());
        if (figures.throttles() > 0) {
            registry.counter(PREFIX + "throttles", base).increment(figures.throttles());
            registry.counter(PREFIX + "retry.after.seconds", base).increment(figures.retryAfterSeconds());
        }
        long now = System.currentTimeMillis() / 1000L;
        gauge("last.attempt.timestamp.seconds", tenantId, kind).set(now);
        if ("APPLIED".equals(state)) gauge("last.success.timestamp.seconds", tenantId, kind).set(now);
        gauge("last.duration.seconds", tenantId, kind).set(duration == null ? 0 : Math.max(0, duration.toSeconds()));
    }

    /**
     * The age of the stalest enabled source of this kind in the tenant, in seconds since its last success, and the seconds
     * by which it is past its freshness SLO (its schedule plus 15 minutes), zero while within it.
     */
    public void recordCursorAge(UUID tenantId, String kind, long ageSeconds, long overSloSeconds) {
        if (registry == null || tenantId == null) return;
        gauge("cursor.age.seconds", tenantId, kind).set(Math.max(0, ageSeconds));
        gauge("cursor.age.over.slo.seconds", tenantId, kind).set(Math.max(0, overSloSeconds));
    }

    private void record(Tags base, String outcome, int count) {
        if (count > 0) registry.counter(PREFIX + "records", base.and("outcome", outcome)).increment(count);
    }

    private AtomicLong gauge(String name, UUID tenantId, String kind) {
        String key = name + "|" + tenantId + "|" + bounded(kind, KINDS);
        return gauges.computeIfAbsent(key, k -> {
            AtomicLong holder = new AtomicLong();
            Gauge.builder(PREFIX + name, holder, AtomicLong::get).tags(tags(tenantId, kind)).register(registry);
            return holder;
        });
    }

    private static Tags tags(UUID tenantId, String kind) {
        return Tags.of("tenant", tenantId.toString(), "kind", bounded(kind, KINDS));
    }

    private static String bounded(String value, Set<String> allowed) {
        return value != null && allowed.contains(value) ? value : "OTHER";
    }
}
