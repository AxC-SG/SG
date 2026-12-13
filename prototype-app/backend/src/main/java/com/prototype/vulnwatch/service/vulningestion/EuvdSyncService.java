package com.prototype.vulnwatch.service.vulningestion;

import com.prototype.vulnwatch.client.EuvdApiClient;
import com.prototype.vulnwatch.domain.SyncRun;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.dto.IngestionResult;
import com.prototype.vulnwatch.dto.SyncTriggerResponse;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.ObservationIngestionService;
import com.prototype.vulnwatch.service.VulnerabilityIntelligenceService;
import java.util.List;
import java.util.LinkedHashSet;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.task.TaskExecutor;
import org.springframework.stereotype.Service;

@Service
public class EuvdSyncService {

    private final EuvdApiClient euvdApiClient;
    private final ObservationIngestionService observationIngestionService;
    private final VulnerabilitySyncRunService syncRunService;
    private final VulnerabilityIngestionEffectsService effectsService;
    private final TaskExecutor ingestionExecutor;
    private final VulnerabilityRepository vulnerabilityRepository;

    @org.springframework.beans.factory.annotation.Value("${app.euvd.max-pages-per-sync:200}")
    private int maxPagesPerSync;

    @org.springframework.beans.factory.annotation.Value("${app.euvd.baseline-max-pages:10000}")
    private int baselineMaxPages;


    private FeedRunCheckpointService checkpoints;

    @org.springframework.beans.factory.annotation.Autowired
    void configureCheckpoints(FeedRunCheckpointService checkpoints) {
        this.checkpoints = checkpoints;
    }

    private record Scope(EuvdApiClient.Scan request, int maxPages,
                         List<EuvdApiClient.Scan> windows,Integer expectedTotal) {
        Scope(EuvdApiClient.Scan request,int maxPages) { this(request,maxPages,null,null); }
    }

    public EuvdSyncService(
            EuvdApiClient euvdApiClient,
            ObservationIngestionService observationIngestionService,
            VulnerabilitySyncRunService syncRunService,
            VulnerabilityIngestionEffectsService effectsService,
            @Qualifier("integrationQueueExecutor") TaskExecutor ingestionExecutor,
            VulnerabilityRepository vulnerabilityRepository
    ) {
        this.euvdApiClient = euvdApiClient;
        this.observationIngestionService = observationIngestionService;
        this.syncRunService = syncRunService;
        this.effectsService = effectsService;
        this.ingestionExecutor = ingestionExecutor;
        this.vulnerabilityRepository = vulnerabilityRepository;
    }

    public SyncTriggerResponse triggerEuvdSync() {
        VulnerabilitySyncRunService.TriggerDecision decision =
                syncRunService.prepareQueuedRun("EUVD", List.of("EUVD"));
        return decision.toResponse("EUVD sync is already in progress", "EUVD sync queued");
    }

    public void executeEuvdSyncAsync(UUID runId) {
        SyncRun run = syncRunService.markRunning(runId);
        executeEuvdSync(run);
    }

    public IngestionResult syncEuvd() {
        SyncRun run = syncRunService.createRunningRun("EUVD");
        return executeEuvdSync(run);
    }

    private IngestionResult executeEuvdSync(SyncRun run) {
        var progress = FeedRunCheckpointService.Progress.initial();
        Set<UUID> changedVulnerabilityIds = new LinkedHashSet<>();
        Set<String> seen = new HashSet<>();
        try {
            var scope = checkpoints == null
                    ? new FeedRunCheckpointService.RunScope<>(new Scope(null, Math.max(1, maxPagesPerSync)), progress)
                    : checkpoints.open(run, "euvd", Scope.class,
                            () -> initialScope(run));
            progress = scope.progress();
            if (scope.input().windows() != null) return executeWindowedBaseline(run,scope,changedVulnerabilityIds);
            Map<String, Object> metadata = new java.util.LinkedHashMap<>();
            metadata.put("pageSize", scope.input().request() == null ? euvdApiClient.perPage() : scope.input().request().pageSize());
            metadata.put("maxPagesPerSync", scope.input().maxPages());
            if (scope.input().request() != null && scope.input().request().fromUpdatedDate() != null) {
                metadata.put("fromUpdatedDate", scope.input().request().fromUpdatedDate());
                metadata.put("toUpdatedDate", scope.input().request().toUpdatedDate());
            } else if (checkpoints == null) {
                metadata.put("updatedWindowDays", euvdApiClient.updatedWindowDays());
            }
            syncRunService.applyRunMetadata(run, "euvd", metadata);

            while (!progress.finished() && progress.nextBatch() < scope.input().maxPages()) {
                int position = progress.nextBatch();
                var page = checkpoints == null ? euvdApiClient.fetchPage(position) : euvdApiClient.fetchPage(position, scope.input().request());
                if (page.pageNumber() != position) throw new IllegalStateException("EUVD returned an unexpected page position");
                Integer total = page.totalResults();
                if (progress.reportedTotal() != null && !progress.reportedTotal().equals(total)) {
                    throw new IllegalStateException("EUVD reported total changed during pagination");
                }
                int fetched = Math.addExact(progress.fetched(), page.records().size());
                if (total != null && fetched > total) throw new IllegalStateException("EUVD returned more records than its reported total");
                boolean finished = total != null && fetched == total;
                if (page.records().isEmpty() || page.records().size() < page.pageSize()) {
                    if (total != null && fetched < total) throw new IllegalStateException("EUVD returned an incomplete page");
                    finished = true;
                }
                var keys = page.records().stream().map(EuvdApiClient.EuvdRecord::sourceRecordId).toList();
                java.util.function.Supplier<FeedRunCheckpointService.Counts> stage =
                        () -> stagePage(page.records(), changedVulnerabilityIds);
                if (checkpoints != null) {
                    progress = checkpoints.commit(run, progress, null, keys, null, total, finished, stage);
                } else {
                    for (String key : keys) {
                        if (key == null || key.isBlank() || !seen.add(key)) {
                            throw new IllegalStateException("EUVD returned a missing or repeated source record ID");
                        }
                    }
                    progress = progress.advance(null, total, stage.get(), finished);
                    run.setRecordsFetched(progress.fetched());
                    run.setRecordsInserted(progress.inserted());
                    run.setRecordsUpdated(progress.updated());
                    syncRunService.save(run);
                }
            }
            if (!progress.finished()) throw new IllegalStateException("EUVD page limit reached before the feed ended");
            effectsService.recomputeCveDeltas(changedVulnerabilityIds);
            return complete(run, progress, "completed", "EUVD sync complete");
        } catch (VulnerabilityAttemptService.StaleAttemptException stale) {
            throw stale;
        } catch (Exception failure) {
            return complete(run, progress, "failed", failure.getMessage());
        }
    }

    private Scope initialScope(SyncRun run) {
        boolean baseline = false;
        if (run.getMetadataJson() != null) {
            try {
                baseline = new com.fasterxml.jackson.databind.ObjectMapper()
                        .readTree(run.getMetadataJson()).path("fullBaseline").asBoolean(false);
            } catch (java.io.IOException invalid) {
                throw new IllegalArgumentException("Invalid EUVD run metadata", invalid);
            }
        }
        if (baseline) {
            var request = euvdApiClient.baseline();
            Integer total = euvdApiClient.fetchPage(0,request).totalResults();
            if (total == null) throw new IllegalStateException("EUVD baseline requires a reported catalog total");
            return new Scope(request,Math.max(1,baselineMaxPages),euvdApiClient.baselineWindows(),total);
        }
        return new Scope(euvdApiClient.scan(),Math.max(1,maxPagesPerSync));
    }

    private IngestionResult executeWindowedBaseline(SyncRun run,FeedRunCheckpointService.RunScope<Scope> saved,Set<UUID> changed) {
        var progress=saved.progress();
        try {
            var windows=saved.input().windows();
            if(windows.isEmpty())throw new IllegalStateException("EUVD baseline windows are empty");
            syncRunService.applyRunMetadata(run,"euvd",Map.of("acquisition",
                    windows.get(0).fromUpdatedDate()!=null ? "updated-date-windows" : "publication-date-windows",
                    "windows",windows.size(),"expectedTotal",saved.input().expectedTotal()));
            while(!progress.finished() && progress.nextBatch()<saved.input().maxPages()) {
                String[] cursor=(progress.cursor()==null?"0:0:-1:0":progress.cursor()).split(":");
                if(cursor.length!=4)throw new IllegalStateException("Legacy partition checkpoint requires a fresh full-date baseline");
                int window=Integer.parseInt(cursor[0]),position=Integer.parseInt(cursor[1]),
                        expected=Integer.parseInt(cursor[2]),consumed=Integer.parseInt(cursor[3]);
                if(window<0 || window>=windows.size() || position<0 || position>=saved.input().maxPages())throw new IllegalStateException("EUVD window exceeded the bounded page budget");
                var page=euvdApiClient.fetchPage(position,windows.get(window));
                Integer total=page.totalResults();
                if(page.pageNumber()!=position || total==null || total<0 || total>saved.input().expectedTotal() || (expected>=0 && total!=expected))
                    throw new IllegalStateException("EUVD window total or page changed; coverage cannot be confirmed");
                int fetched=Math.addExact(consumed,page.records().size());
                if(fetched>total || (page.records().size()<page.pageSize() && fetched<total))
                    throw new IllegalStateException("EUVD window returned incomplete coverage");
                boolean end=fetched==total;
                String next=end?(window+1)+":0:-1:0":window+":"+(position+1)+":"+total+":"+fetched;
                boolean finished=end && window+1==windows.size();
                if(finished && Math.addExact(progress.fetched(),page.records().size())!=saved.input().expectedTotal())
                    throw new IllegalStateException("EUVD dated coverage differs from the frozen catalog total");
                progress=checkpoints.commit(run,progress,progress.cursor(),page.records().stream()
                        .map(EuvdApiClient.EuvdRecord::sourceRecordId).toList(),next,saved.input().expectedTotal(),finished,
                        ()->stagePage(page.records(),changed));
            }
            if(!progress.finished())throw new IllegalStateException("EUVD baseline page budget exhausted");
            effectsService.recomputeCveDeltas(changed);
            return complete(run,progress,"completed","EUVD full dated baseline complete");
        } catch(VulnerabilityAttemptService.StaleAttemptException stale) { throw stale; }
        catch(Exception failure) { return complete(run,progress,"failed",failure.getMessage()); }
    }

    private FeedRunCheckpointService.Counts stagePage(List<EuvdApiClient.EuvdRecord> records, Set<UUID> changed) {
        int inserted = 0;
        int updated = 0;
        for (var record : records) {
            VulnerabilityIntelligenceService.ObservationUpsertResult result =
                observationIngestionService.upsertObservation(
                        new VulnerabilityIntelligenceService.ObservationUpsertRequest(
                                record.externalId(),
                                "euvd",
                                record.sourceRecordId(),
                                record.sourceUrl(),
                                record.title(),
                                record.description(),
                                record.severity() == null ? "UNKNOWN" : record.severity(),
                                record.cvssScore(),
                                record.cvssVector(),
                                null,
                                Boolean.FALSE,
                                null,
                                null,
                                record.referencesJson(),
                                record.sourceRecordId(),
                                record.publishedAt(),
                                record.lastModifiedAt(),
                                record.rawJson()
                        )
                );
            Vulnerability vulnerability = result.vulnerability();
            if (vulnerability != null && vulnerability.getId() != null) changed.add(vulnerability.getId());
            if (result.vulnerabilityCreated()) inserted++;
            else updated++;
        }
        return new FeedRunCheckpointService.Counts(records.size(), inserted, updated, 0);
    }

    private IngestionResult complete(SyncRun run, FeedRunCheckpointService.Progress progress, String status, String message) {
        boolean ok = "completed".equals(status);
        syncRunService.completeRun(run, status, progress.fetched(), progress.inserted(), progress.updated(), 0, ok ? null : message);
        return new IngestionResult(ok ? "ok" : status, progress.fetched(), progress.inserted(), progress.updated(), message);
    }
}
