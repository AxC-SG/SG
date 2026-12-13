package com.prototype.vulnwatch.service.vulningestion;

import com.prototype.vulnwatch.client.http.OsvApiClient;
import com.prototype.vulnwatch.domain.SyncRun;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.springframework.stereotype.Service;

/** Platform-owner bulk operation; archive identity and batch commits are pinned before any evidence is staged. */
@Service
public class OsvArchiveImportService {
    record Snapshot(String sha256, long bytes) {}
    private final OsvApiClient client;
    private final OsvPlatformService platform;
    private final FeedRunCheckpointService checkpoints;
    private final VulnerabilitySyncRunService runs;
    private final OsvObservationNormalizer normalizer;

    public OsvArchiveImportService(OsvApiClient client, OsvPlatformService platform,
            FeedRunCheckpointService checkpoints, VulnerabilitySyncRunService runs, OsvObservationNormalizer normalizer) {
        this.client = client;
        this.platform = platform;
        this.checkpoints = checkpoints;
        this.runs = runs;
        this.normalizer = normalizer;
    }

    public int importArchive(SyncRun run, Path archive, String expectedSha256) throws Exception {
        if (!java.util.Set.of("OSV", "GHSA").contains(run.getSyncType())) throw new IllegalArgumentException("OSV-format archive run required");
        if (expectedSha256 == null || !expectedSha256.matches("[a-f0-9]{64}")) throw new IllegalArgumentException("Pinned SHA-256 required");
        var digest = MessageDigest.getInstance("SHA-256");
        try (var input = Files.newInputStream(archive)) {
            byte[] buffer = new byte[1024 * 1024];
            int count;
            while ((count = input.read(buffer)) != -1) digest.update(buffer, 0, count);
        }
        if (!expectedSha256.equals(HexFormat.of().formatHex(digest.digest()))) throw new IllegalArgumentException("Archive checksum changed");
        Snapshot input = new Snapshot(expectedSha256, Files.size(archive));
        var saved = checkpoints.open(run, "osv-archive", Snapshot.class, () -> input);
        if (!input.equals(saved.input())) throw new IllegalArgumentException("Archive checkpoint belongs to a different snapshot");
        var progress = new FeedRunCheckpointService.Progress[]{saved.progress()};
        if (progress[0].finished()) return progress[0].fetched();
        var batch = new ArrayList<OsvApiClient.OsvVulnerability>(100);
        int skip = progress[0].fetched();
        int[] visited = {0};
        Runnable flush = () -> {
            if (batch.isEmpty()) return;
            try {
                if (Files.getFileStore(archive).getUsableSpace() < 10L * 1024 * 1024 * 1024)
                    throw new IllegalStateException("OSV import paused before exhausting local disk; committed checkpoint retained");
            } catch (java.io.IOException failure) { throw new IllegalStateException(failure); }
            List<OsvApiClient.OsvVulnerability> records = List.copyOf(batch);
            progress[0] = checkpoints.commit(run, progress[0], Integer.toString(progress[0].fetched()),
                    records.stream().map(OsvApiClient.OsvVulnerability::getId).toList(), null, null, false, () -> {
                        for (var record : records) {
                            String ecosystem = "UNKNOWN", name = record.getId();
                            if (record.getAffected() != null) for (var affected : record.getAffected()) {
                                var pkg = affected.getPackage_info();
                                if (pkg != null && pkg.getName() != null && pkg.getEcosystem() != null) {
                                    ecosystem = pkg.getEcosystem(); name = pkg.getName(); break;
                                }
                            }
                            if ("OSV".equals(run.getSyncType())) platform.saveOsvAdvisory(ecosystem, name, record);
                            else try { normalizer.stage(record, "ghsa"); }
                            catch (com.fasterxml.jackson.core.JsonProcessingException invalid) { throw new IllegalStateException(invalid); }
                        }
                        return new FeedRunCheckpointService.Counts(records.size(), records.size(), 0, 0);
                    });
            batch.clear();
        };
        try {
            int total = client.streamLocalDataset(archive, record -> {
                if (visited[0]++ < skip) return;
                batch.add(record);
                if (batch.size() == 100) flush.run();
            });
            flush.run();
            if (total != progress[0].fetched()) throw new IllegalStateException("Archive record count disagrees with committed checkpoint");
            progress[0] = checkpoints.commit(run, progress[0], "end", List.of(), null, total, true,
                    () -> new FeedRunCheckpointService.Counts(0, 0, 0, 0));
            runs.completeRun(run, "completed", total, total, 0, 0, null);
            return total;
        } catch (RuntimeException | java.io.IOException failure) {
            runs.completeRun(run, "failed", progress[0].fetched(), progress[0].inserted(), 0, 1,
                    "OSV archive failed; committed checkpoint and previous intelligence retained: " + failure.getClass().getSimpleName());
            throw failure;
        }
    }
}
