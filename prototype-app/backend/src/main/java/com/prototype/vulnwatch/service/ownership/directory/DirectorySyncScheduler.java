package com.prototype.vulnwatch.service.ownership.directory;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * The one scheduled entry point of the directory sync, for every provider kind (ServiceNow, Entra ID, Okta), on the
 * five-minute UTC schedule. Background tasks are skipped on {@code api} and {@code schema-migrator} nodes through
 * {@link BackgroundTaskExecutionPolicy}. Each kind has its own feature switch, all off by default:
 * {@code app.ownership.servicenow.directory-enabled}, {@code app.ownership.entra.directory-enabled} and
 * {@code app.ownership.okta.directory-enabled}. The tenant list is read at platform level and every run then selects its
 * tenant explicitly, so a run without one fails closed ({@link DirectoryProviderSync#requireExplicitTenant}). A failing
 * tenant or source never stops the next. The run rules live in {@link DirectoryProviderSync}; the metrics are written by
 * the engine, and this class only adds each tick's cursor age.
 */
@Component
public class DirectorySyncScheduler {

    private static final Logger LOG = LoggerFactory.getLogger(DirectorySyncScheduler.class);
    private static final List<String> KIND_ORDER = List.of("SERVICENOW", "ENTRA", "OKTA");

    private final TenantService tenants;
    private final DirectoryProviderSync engine;
    private final List<DirectoryProviderClient> providers;
    private final BackgroundTaskExecutionPolicy backgroundTasks;
    private final DirectorySyncMetrics metrics;
    private final Map<String, Boolean> enabledByKind;
    private final Duration serviceNowMaxRun;
    private final Duration externalMaxRun;

    public DirectorySyncScheduler(TenantService tenants, DirectoryProviderSync engine, List<DirectoryProviderClient> providers,
                                  BackgroundTaskExecutionPolicy backgroundTasks, DirectorySyncMetrics metrics,
                                  @Value("${app.ownership.servicenow.directory-enabled:false}") boolean serviceNowEnabled,
                                  @Value("${app.ownership.entra.directory-enabled:false}") boolean entraEnabled,
                                  @Value("${app.ownership.okta.directory-enabled:false}") boolean oktaEnabled,
                                  @Value("${app.ownership.servicenow.directory-sync.max-run-duration:PT4H}") Duration serviceNowMaxRun,
                                  @Value("${app.ownership.external-directory-sync.max-run-duration:PT4H}") Duration externalMaxRun) {
        this.tenants = tenants;
        this.engine = engine;
        this.providers = providers.stream().sorted(Comparator.comparingInt(provider -> KIND_ORDER.indexOf(provider.kind()))).toList();
        this.backgroundTasks = backgroundTasks;
        this.metrics = metrics;
        this.enabledByKind = Map.of("SERVICENOW", serviceNowEnabled, "ENTRA", entraEnabled, "OKTA", oktaEnabled);
        this.serviceNowMaxRun = serviceNowMaxRun;
        this.externalMaxRun = externalMaxRun;
    }

    /** The worker tick. The cron property keeps the name the ServiceNow sync always used. A kind that is off does nothing. */
    @Scheduled(zone = "UTC", cron = "${app.ownership.servicenow.directory-sync.cron:0 */5 * * * *}")
    public void runScheduled() {
        if (providers.stream().noneMatch(provider -> enabled(provider.kind()))) return;
        if (!backgroundTasks.allowsBackgroundTask("ownership.directory-sync")) return;
        for (Tenant tenant : TenantContext.runAsPlatform(tenants::listActiveTenants)) {
            try {
                runForTenant(tenant);
            } catch (RuntimeException ex) {
                LOG.warn("Directory sync failed for tenant {}: {}", tenant.getId(), ex.getClass().getSimpleName());
            }
        }
    }

    /** Runs each enabled kind's sources of the tenant that have a queued or due run, then records the tenant's cursor ages. */
    public List<DirectoryProviderSync.RunResult> runForTenant(Tenant tenant) {
        DirectoryProviderSync.requireExplicitTenant(tenant);
        List<DirectoryProviderSync.RunResult> results = new ArrayList<>();
        for (DirectoryProviderClient provider : providers) {
            if (enabled(provider.kind())) results.addAll(engine.runForTenant(tenant, provider, true, maxRun(provider.kind())));
        }
        recordCursorAges(tenant);
        return results;
    }

    /** Claims and executes at most one run of {@code sourceId} of {@code kind}; empty when nothing is due or the kind is unknown. */
    public Optional<DirectoryProviderSync.RunResult> runSource(Tenant tenant, UUID sourceId, String kind) {
        DirectoryProviderSync.requireExplicitTenant(tenant);
        return providers.stream().filter(provider -> provider.kind().equals(kind)).findFirst()
                .flatMap(provider -> engine.runSource(tenant, sourceId, provider, enabled(kind), maxRun(kind)));
    }

    private void recordCursorAges(Tenant tenant) {
        try {
            engine.cursorAgesSeconds(tenant).forEach((kind, age) -> {
                if (enabled(kind)) metrics.recordCursorAge(tenant.getId(), kind, age.ageSeconds(), age.overSloSeconds());
            });
        } catch (RuntimeException ex) {
            LOG.warn("Directory sync cursor age unavailable for tenant {}: {}", tenant.getId(), ex.getClass().getSimpleName());
        }
    }

    private boolean enabled(String kind) {
        return enabledByKind.getOrDefault(kind, false);
    }

    private Duration maxRun(String kind) {
        return "SERVICENOW".equals(kind) ? serviceNowMaxRun : externalMaxRun;
    }
}
