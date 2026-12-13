package com.prototype.vulnwatch.packageintel;

import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
public class PackageIntelligenceWorker {
    private final PackagePlatformStore store;
    private final PackageEvidenceCollector collector;
    private final BackgroundTaskExecutionPolicy background;
    private final TenantPackageIntelligenceWorker tenants;
    public PackageIntelligenceWorker(PackagePlatformStore store,PackageEvidenceCollector collector,BackgroundTaskExecutionPolicy background,TenantPackageIntelligenceWorker tenants) {
        this.store=store;this.collector=collector;this.background=background;this.tenants=tenants;
    }
    @Scheduled(fixedDelayString="${app.package-intelligence.poll-ms:5000}")
    public void poll() {
        if(!background.allowsBackgroundTask("package-intelligence") || !store.enabled()) return;
        var work=store.claim();if(work==null) return;
        try {
            var authorization=tenants.authorizedDemand(work.packageId());
            if(authorization==TenantPackageIntelligenceWorker.Authorization.NONE){store.cancel(work);return;}
            if(authorization==TenantPackageIntelligenceWorker.Authorization.RETRY){store.deferAuthorization(work);return;}
            store.publish(work,collector.collect(work.coordinate(),work.graphRequested()));}
        catch(DepsDevClient.ProviderFailure e) {store.fail(work,e);}
        catch(RuntimeException e) {store.fail(work,502);}
    }
}
