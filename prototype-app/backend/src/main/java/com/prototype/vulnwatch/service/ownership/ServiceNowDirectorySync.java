package com.prototype.vulnwatch.service.ownership;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.ownership.DirectoryImportService.ProviderRunCounts;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderSync;
import com.prototype.vulnwatch.service.ownership.directory.ServiceNowDirectoryProvider;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The ServiceNow entry point of the directory sync (Phase 0B contract §1.3, §1.5, §1.7). It keeps the feature switch and
 * delegates each run to the shared {@link DirectoryProviderSync} engine through {@link ServiceNowDirectoryProvider}. It
 * is not scheduled: {@code DirectorySyncScheduler} is the single scheduled entry point for every kind and runs the same
 * engine. The run rules (queued and due runs, the anomaly gate, per-page cursors, complete-scan-only deactivation) are
 * documented on the engine.
 */
@Component
public class ServiceNowDirectorySync {

    public record RunResult(UUID runId, String state, boolean complete, ProviderRunCounts counts, List<String> anomalyTables) { }

    public static final String SYSTEM_ACTOR = "system:servicenow-directory-sync";
    static final Duration COMPLETE_EVERY = DirectoryProviderSync.COMPLETE_EVERY;

    private final DirectoryProviderSync engine;
    private final ServiceNowDirectoryProvider provider;
    private final boolean enabled;
    private final Duration maxRunDuration;

    public ServiceNowDirectorySync(DirectoryProviderSync engine, ServiceNowDirectoryProvider provider,
                                   @Value("${app.ownership.servicenow.directory-enabled:false}") boolean enabled,
                                   @Value("${app.ownership.servicenow.directory-sync.max-run-duration:PT4H}") Duration maxRunDuration) {
        this.engine = engine;
        this.provider = provider;
        this.enabled = enabled;
        this.maxRunDuration = maxRunDuration;
    }

    /** Runs each of the tenant's enabled ServiceNow sources that has a queued or due run. */
    public List<RunResult> runForTenant(Tenant tenant) {
        return engine.runForTenant(tenant, provider, enabled, maxRunDuration).stream().map(ServiceNowDirectorySync::result).toList();
    }

    /** Claims and executes at most one run of {@code sourceId}; empty when nothing is queued or due, or another run holds it. */
    public Optional<RunResult> runSource(Tenant tenant, UUID sourceId) {
        return engine.runSource(tenant, sourceId, provider, enabled, maxRunDuration).map(ServiceNowDirectorySync::result);
    }

    static String anomalyKey(UUID sourceId, String table) {
        return DirectoryProviderSync.anomalyKey(sourceId, table);
    }

    private static RunResult result(DirectoryProviderSync.RunResult run) {
        return new RunResult(run.runId(), run.state(), run.complete(), run.counts(), run.anomalyTables());
    }
}
