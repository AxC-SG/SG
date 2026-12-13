package com.prototype.vulnwatch.service.vulningestion;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.SyncRun;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.service.IntelligenceStagingService;
import com.prototype.vulnwatch.service.VulnerabilityIntelligenceService;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Full CSV processing uses a frozen known-CVE cohort and the existing reviewed publication pipeline. */
@Service
public class EpssArchiveImportService {
    record Scope(String sha256, Instant published, String model, UUID upper, Instant cohortBefore) {}
    private final JdbcTemplate jdbc;
    private final IntelligenceStagingService staging;
    private final FeedRunCheckpointService checkpoints;
    private final VulnerabilitySyncRunService runs;
    private final ObjectMapper mapper;
    public EpssArchiveImportService(JdbcTemplate jdbc, IntelligenceStagingService staging,
            FeedRunCheckpointService checkpoints, VulnerabilitySyncRunService runs, ObjectMapper mapper) {
        this.jdbc=jdbc;this.staging=staging;this.checkpoints=checkpoints;this.runs=runs;this.mapper=mapper;
    }
    public int importArchive(SyncRun run, Path file, String sha256) throws Exception {
        if(!"EPSS".equals(run.getSyncType()) || sha256==null || !sha256.matches("[a-f0-9]{64}"))throw new IllegalArgumentException("Pinned EPSS run required");
        if(Files.size(file)>32L*1024*1024)throw new IllegalArgumentException("EPSS compressed snapshot exceeds 32 MiB");
        var digest=MessageDigest.getInstance("SHA-256");
        try(var input=Files.newInputStream(file)) { byte[] buffer=new byte[1024*1024];int n;while((n=input.read(buffer))!=-1)digest.update(buffer,0,n); }
        if(!sha256.equals(HexFormat.of().formatHex(digest.digest())))throw new IllegalArgumentException("EPSS checksum changed");
        EpssDailyCsv.Snapshot snapshot;
        try(var input=Files.newInputStream(file)) { snapshot=EpssDailyCsv.read(input); }
        var saved=checkpoints.open(run,"epss-csv",Scope.class,()->{
            UUID upper=jdbc.query("select id from platform.vulnerabilities where external_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$' and created_at<=? order by id desc limit 1",
                    (rs,row)->rs.getObject(1,UUID.class),java.sql.Timestamp.from(run.getStartedAt())).stream().findFirst().orElse(null);
            return new Scope(sha256,snapshot.published(),snapshot.model(),upper,run.getStartedAt());
        });
        if(!sha256.equals(saved.input().sha256()) || !snapshot.published().equals(saved.input().published()))throw new IllegalArgumentException("EPSS checkpoint snapshot changed");
        var progress=saved.progress();
        try {
            while(!progress.finished()) {
                UUID after=progress.cursor()==null?null:UUID.fromString(progress.cursor());
                List<Vulnerability> page=saved.input().upper()==null?List.of():jdbc.query("""
                    select id,external_id,epss_score from platform.vulnerabilities
                    where id<=? and (?::uuid is null or id>?::uuid) and created_at<=?
                      and external_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$' and not intelligence_withdrawn
                      and (epss_updated_at is null or epss_updated_at<=?)
                    order by id limit 100
                    """,(rs,row)->{ var v=new Vulnerability();v.setId(rs.getObject(1,UUID.class));v.setExternalId(rs.getString(2));v.setEpssScore((Double)rs.getObject(3));return v; },
                    saved.input().upper(),after,after,java.sql.Timestamp.from(saved.input().cohortBefore()),java.sql.Timestamp.from(snapshot.published()));
                String next=page.isEmpty()?progress.cursor():page.get(page.size()-1).getId().toString();
                progress=checkpoints.commit(run,progress,progress.cursor(),page.stream().map(Vulnerability::getExternalId).toList(),next,null,page.size()<100,()->{
                    int scored=0;
                    for(var v:page) {
                        var score=snapshot.scores().get(v.getExternalId());
                        if(score!=null) {
                            String raw;
                            try { raw=mapper.writeValueAsString(Map.of("cve",v.getExternalId(),"epss",score.probability(),"percentile",score.percentile(),"model",snapshot.model(),"date",snapshot.published().toString())); }
                            catch(com.fasterxml.jackson.core.JsonProcessingException invalid) { throw new IllegalStateException(invalid); }
                            staging.observation(new VulnerabilityIntelligenceService.ObservationUpsertRequest(v.getExternalId(),"epss",v.getExternalId(),
                                    "https://www.first.org/epss/data",null,null,null,null,null,score.probability(),null,null,null,null,null,null,snapshot.published(),raw));
                            v.setEpssScore(score.probability());scored++;
                        }
                        v.setEpssUpdatedAt(snapshot.published());staging.metadata(v,"epss");
                    }
                    return new FeedRunCheckpointService.Counts(page.size(),0,scored,0);
                });
            }
            runs.completeRun(run,"completed",progress.fetched(),0,progress.updated(),0,null);
            return progress.fetched();
        } catch(RuntimeException failure) {
            runs.completeRun(run,"failed",progress.fetched(),0,progress.updated(),1,"EPSS CSV import failed; checkpoint retained: "+failure.getClass().getSimpleName());throw failure;
        }
    }
}
