package com.prototype.vulnwatch.packageintel;

import com.prototype.vulnwatch.service.*;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/** Fair bounded intake catches both committed BOM imports and infra discovery, including missed events. */
@Service
public class TenantPackageIntelligenceWorker {
    private final TenantService tenants;
    private final TenantPackageIntelligenceService service;
    private final BackgroundTaskExecutionPolicy background;
    private final PackagePlatformStore platform;
    private final PackageRefreshService refreshes;
    private final AtomicInteger cursor=new AtomicInteger();
    public TenantPackageIntelligenceWorker(TenantService tenants,TenantPackageIntelligenceService service,BackgroundTaskExecutionPolicy background,PackagePlatformStore platform,PackageRefreshService refreshes){this.refreshes=refreshes;this.tenants=tenants;this.service=service;this.background=background;this.platform=platform;}
    @Scheduled(fixedDelayString="${app.package-intelligence.tenant-poll-ms:10000}")
    public void poll() {
        if(!background.allowsBackgroundTask("tenant-package-intelligence") || !platform.ready()) return;
        TenantContext.runAsPlatform(()->{
            var active=tenants.listActiveTenants();if(active.isEmpty()) return null;
            long end=System.nanoTime()+java.time.Duration.ofSeconds(3).toNanos();
            for(int n=0;n<Math.min(4,active.size()) && System.nanoTime()<end;n++) {
                var tenant=active.get(Math.floorMod(cursor.getAndIncrement(),active.size()));
                try {service.consumePublication(tenant);refreshes.process(tenant);service.scan(tenant);}catch(RuntimeException e){org.slf4j.LoggerFactory.getLogger(getClass()).warn("Package evaluation unavailable tenant={} category={}",tenant.getId(),e.getClass().getSimpleName());}
            }
            return null;
        });
    }
    public enum Authorization { ALLOWED, NONE, RETRY }
    public Authorization authorizedDemand(UUID packageId) {
        return TenantContext.runAsPlatform(()->{
            UUID after=null;long deadline=System.nanoTime()+java.time.Duration.ofSeconds(15).toNanos();
            while(System.nanoTime()<deadline) {
                var subscribers=platform.subscribers(packageId,after);
                if(subscribers.isEmpty()) return Authorization.NONE;
                for(UUID id:subscribers) {
                    if(System.nanoTime()>=deadline) return Authorization.RETRY;
                    try {
                        var tenant=tenants.resolveActiveTenantForBackgroundWork(id);
                        if(service.hasDemand(tenant,packageId)) return Authorization.ALLOWED;
                    } catch(org.springframework.web.server.ResponseStatusException ignored) {
                        // Deleted or inactive tenant is not a disclosure authorization.
                    } catch(RuntimeException unavailable) {return Authorization.RETRY;}
                }
                after=subscribers.get(subscribers.size()-1);
            }
            return Authorization.RETRY;
        });
    }
}
