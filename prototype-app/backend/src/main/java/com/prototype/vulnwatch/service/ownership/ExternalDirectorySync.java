package com.prototype.vulnwatch.service.ownership;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderSync;
import java.time.Duration;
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
 * The scheduled entry point of the directory sync for Entra ID and Okta, the counterpart of {@link ServiceNowDirectorySync}.
 * Each kind has its own feature switch ({@code app.ownership.entra.directory-enabled}, {@code app.ownership.okta.directory-enabled}),
 * both off by default. The tenant list is read at platform level; every run then selects its tenant explicitly, so a tenant
 * that cannot be selected is skipped and nothing runs without one.
 */
@Component
public class ExternalDirectorySync {

    private static final Logger LOG = LoggerFactory.getLogger(ExternalDirectorySync.class);

    private final TenantService tenants;
    private final DirectoryProviderSync engine;
    private final List<DirectoryProviderClient> providers;
    private final BackgroundTaskExecutionPolicy backgroundTasks;
    private final Map<String, Boolean> enabledByKind;
    private final Duration maxRunDuration;

    public ExternalDirectorySync(TenantService tenants, DirectoryProviderSync engine, List<DirectoryProviderClient> providers,
                                 BackgroundTaskExecutionPolicy backgroundTasks,
                                 @Value("${app.ownership.entra.directory-enabled:false}") boolean entraEnabled,
                                 @Value("${app.ownership.okta.directory-enabled:false}") boolean oktaEnabled,
                                 @Value("${app.ownership.external-directory-sync.max-run-duration:PT4H}") Duration maxRunDuration) {
        this.tenants = tenants;
        this.engine = engine;
        this.providers = providers.stream().filter(provider -> !IdentitySourceService.KIND.equals(provider.kind())).toList();
        this.backgroundTasks = backgroundTasks;
        this.enabledByKind = Map.of("ENTRA", entraEnabled, "OKTA", oktaEnabled);
        this.maxRunDuration = maxRunDuration;
    }

    /** The worker tick, on the same five-minute UTC schedule as the other connector syncs. A kind that is off does nothing. */
    @Scheduled(zone = "UTC", cron = "${app.ownership.external-directory-sync.cron:0 */5 * * * *}")
    public void runScheduled() {
        if (providers.stream().noneMatch(provider -> enabled(provider.kind()))) return;
        if (!backgroundTasks.allowsBackgroundTask("ownership.external-directory-sync")) return;
        for (Tenant tenant : TenantContext.runAsPlatform(tenants::listActiveTenants)) {
            try {
                runForTenant(tenant);
            } catch (RuntimeException ex) {
                LOG.warn("External directory sync failed for tenant {}: {}", tenant.getId(), ex.getClass().getSimpleName());
            }
        }
    }

    /** Runs each of the tenant's enabled Entra and Okta sources that has a queued or due run. */
    public List<DirectoryProviderSync.RunResult> runForTenant(Tenant tenant) {
        DirectoryProviderSync.requireExplicitTenant(tenant);
        List<DirectoryProviderSync.RunResult> results = new java.util.ArrayList<>();
        for (DirectoryProviderClient provider : providers) {
            if (enabled(provider.kind())) results.addAll(engine.runForTenant(tenant, provider, true, maxRunDuration));
        }
        return results;
    }

    /** Claims and executes at most one run of {@code sourceId}, whose kind must be Entra or Okta; empty when nothing is due. */
    public Optional<DirectoryProviderSync.RunResult> runSource(Tenant tenant, UUID sourceId, String kind) {
        DirectoryProviderSync.requireExplicitTenant(tenant);
        return providers.stream().filter(provider -> provider.kind().equals(kind)).findFirst()
                .flatMap(provider -> engine.runSource(tenant, sourceId, provider, enabled(kind), maxRunDuration));
    }

    private boolean enabled(String kind) {
        return enabledByKind.getOrDefault(kind, false);
    }
}
