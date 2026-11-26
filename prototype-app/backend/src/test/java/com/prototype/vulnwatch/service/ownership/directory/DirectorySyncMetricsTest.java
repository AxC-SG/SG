package com.prototype.vulnwatch.service.ownership.directory;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class DirectorySyncMetricsTest {

    private static final Set<String> KEYS = Set.of("tenant", "kind", "outcome");
    private static final Set<String> KINDS = Set.of("SERVICENOW", "ENTRA", "OKTA", "OTHER");
    private static final Set<String> OUTCOMES = Set.of("APPLIED", "PARTIAL", "FAILED", "CANCELLED", "OTHER",
            "fetched", "created", "updated", "deactivated", "rejected");
    private static final Pattern UUID_TEXT = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    @Test
    void metricsCarryNoPii() {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        DirectorySyncMetrics metrics = new DirectorySyncMetrics(registry);
        UUID tenant = UUID.randomUUID();

        // Hostile inputs: a name or an email where a kind or a state belongs must never become a tag value.
        metrics.recordRun(tenant, "ENTRA", "APPLIED", Duration.ofSeconds(12), new DirectorySyncMetrics.RunFigures(10, 3, 2, 1, 1, 4, 2, 30));
        metrics.recordRun(tenant, "ada@example.test", "boom for Ada Lovelace", Duration.ofSeconds(1), new DirectorySyncMetrics.RunFigures(1, 0, 0, 0, 0, 0, 0, 0));
        metrics.recordCursorAge(tenant, "OKTA", 600, 120);

        assertThat(registry.getMeters()).isNotEmpty();
        for (Meter meter : registry.getMeters()) {
            assertThat(meter.getId().getName()).startsWith("ownership.directory.sync.");
            meter.getId().getTags().forEach(tag -> {
                assertThat(KEYS).as("tag key").contains(tag.getKey());
                switch (tag.getKey()) {
                    case "tenant" -> assertThat(tag.getValue()).isEqualTo(tenant.toString()).matches(UUID_TEXT);
                    case "kind" -> assertThat(KINDS).as("kind value").contains(tag.getValue());
                    default -> assertThat(OUTCOMES).as("outcome value").contains(tag.getValue());
                }
            });
        }
        assertThat(registry.get("ownership.directory.sync.records").tag("outcome", "created").counter().count()).isEqualTo(3.0);
        assertThat(registry.get("ownership.directory.sync.records").tag("outcome", "deactivated").counter().count()).isEqualTo(1.0);
        assertThat(registry.get("ownership.directory.sync.membership.changes").counter().count()).isEqualTo(4.0);
        assertThat(registry.get("ownership.directory.sync.throttles").counter().count()).isEqualTo(2.0);
        assertThat(registry.get("ownership.directory.sync.retry.after.seconds").counter().count()).isEqualTo(30.0);
        assertThat(registry.get("ownership.directory.sync.cursor.age.seconds").gauge().value()).isEqualTo(600.0);
        assertThat(registry.get("ownership.directory.sync.cursor.age.over.slo.seconds").gauge().value()).isEqualTo(120.0);
        assertThat(registry.get("ownership.directory.sync.last.duration.seconds").tag("kind", "ENTRA").gauge().value()).isEqualTo(12.0);
    }

    @Test
    void withoutARegistryNothingIsRecordedAndNothingFails() {
        DirectorySyncMetrics.none().recordRun(UUID.randomUUID(), "ENTRA", "FAILED", Duration.ZERO, new DirectorySyncMetrics.RunFigures(0, 0, 0, 0, 0, 0, 0, 0));
        DirectorySyncMetrics.none().recordCursorAge(UUID.randomUUID(), "ENTRA", 1, 0);
    }
}
