package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import com.prototype.vulnwatch.service.cbom.CbomIngestionService;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

/** Durable, tenant-scoped work snapshots. Each batch commits its results and checkpoint together. */
@Service
public class BomEvaluationService {
    @org.springframework.beans.factory.annotation.Autowired(required=false)
    private com.prototype.vulnwatch.automation.FindingAutomationStore findingAutomation;
    private final JdbcTemplate jdbc;
    private final BomSourceMappingRepairService sourceMappings;
    private final SourcePackageResolutionService sourcePackages;
    private final BomIngestionRecordRepository boms;
    private final FindingComponentRecomputeService software;
    private final RiskPolicyService riskPolicies;
    private final CbomIngestionService crypto;
    private final AiBomCorrelationReconciler ai;
    private final TransactionTemplate tx;
    @org.springframework.beans.factory.annotation.Value("${app.ai-bom.correlation.writes-enabled:true}")
    private boolean aiWritesEnabled;
    private final com.prototype.vulnwatch.service.cbom.CbomRulePackageService rulePackages;

    public BomEvaluationService(JdbcTemplate jdbc, BomIngestionRecordRepository boms,
            FindingComponentRecomputeService software, RiskPolicyService riskPolicies, CbomIngestionService crypto,
            AiBomCorrelationReconciler ai, PlatformTransactionManager manager,
            com.prototype.vulnwatch.service.cbom.CbomRulePackageService rulePackages, BomSourceMappingRepairService sourceMappings, SourcePackageResolutionService sourcePackages) {
        this.sourceMappings=sourceMappings;this.sourcePackages=sourcePackages;
        this.jdbc=jdbc; this.boms=boms; this.software=software; this.riskPolicies=riskPolicies; this.crypto=crypto; this.ai=ai; this.rulePackages=rulePackages;
        this.tx=new TransactionTemplate(manager);
        this.tx.setTimeout(120);
    }

    public record Request(String mode) { }
    public record Schedule(boolean enabled, int intervalHours, String mode) { }
    public record Accepted(UUID id,UUID bomId) { }

    static String mode(String value) {
        String mode=value==null ? "ALL" : value.toUpperCase(Locale.ROOT);
        if(!Set.of("ALL","UNRESOLVED","CHANGED").contains(mode))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Unsupported evaluation mode");
        return mode;
    }

    public Accepted enqueue(Tenant tenant, UUID bomId, String requestedMode, String actor, String trigger) {
        return enqueue(tenant,bomId,requestedMode,actor,trigger,null);
    }
    private Accepted enqueue(Tenant tenant,UUID bomId,String requestedMode,String actor,String trigger,UUID component) {
        String mode=mode(requestedMode);
        return tx.execute(status -> {
            var sourceBom=activeBom(tenant,bomId);
            // Serialize enqueue with worker/cancellation for this document. A second request returns its active job.
            jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,0))",Object.class,tenant.getId()+":"+bomId);
            var existing=jdbc.queryForList("select id,scope_component_id from bom_evaluation_jobs where tenant_id=? and bom_id=? and status in ('QUEUED','RUNNING')",tenant.getId(),bomId);
            if(!existing.isEmpty()) {
                if(!Objects.equals(component,existing.get(0).get("scope_component_id"))) throw new ResponseStatusException(HttpStatus.CONFLICT,"An evaluation with a different component scope is already active for this BOM");
                crypto.refreshSoftwareReadiness(tenant,sourceBom.getAssetId());
                return new Accepted((UUID)existing.get(0).get("id"),bomId);
            }
            // Refresh catalog-based PQC evidence even for SBOM-only apps; queued vulnerability work is separate.
            crypto.refreshSoftwareReadiness(tenant,sourceBom.getAssetId());
            int repaired=component==null ? sourceMappings.repairExactMappings(tenant,bomId) : 0;
            riskPolicies.getOrCreate(tenant);
            UUID id=UUID.randomUUID();
            jdbc.update("insert into bom_evaluation_jobs(id,tenant_id,bom_id,mode,status,requested_by,trigger_kind,context_fingerprint,scope_component_id) values(?,?,?,?,'QUEUED',?,?,?,?)",
                    id,tenant.getId(),bomId,mode,actor==null?"system":actor,trigger,context(tenant),component);
            if(repaired>0) event(tenant,id,"INFO","SOURCE_MAPPINGS_REPAIRED",repaired+" source mappings repaired using exact same-application package URLs.");
            // Use persisted source contributions; never correlate an unrelated application by package name.
            jdbc.update("""
                insert into bom_evaluation_items(tenant_id,job_id,unit_kind,unit_id,input_fingerprint)
                select distinct ?,?,'SOFTWARE',c.id,%s
                from inventory_components c where c.tenant_id=?
                    and c.asset_id=(select asset_id from bom_ingestion_records where id=? and tenant_id=c.tenant_id)
                    and c.component_status='ACTIVE' and (
                    c.sbom_upload_id=(select sbom_upload_id from bom_ingestion_records where id=? and tenant_id=?)
                    or exists(select 1 from bom_component_contributions x where x.tenant_id=? and x.bom_id=?
                        and x.inventory_component_id=c.id and x.contribution_state='SUPPORTED'))
                """.formatted(BomCorrelationStatus.fingerprintSql("c")),tenant.getId(),id,tenant.getId(),bomId,bomId,tenant.getId(),tenant.getId(),bomId);
            jdbc.update("""
                insert into bom_evaluation_items(tenant_id,job_id,unit_kind,unit_id,input_fingerprint)
                select ?,?,'CRYPTO',id,component_fingerprint from cbom_components
                where tenant_id=? and source_bom_id=? and active=true
                """,tenant.getId(),id,tenant.getId(),bomId);
            jdbc.update("""
                insert into bom_evaluation_items(tenant_id,job_id,unit_kind,unit_id,input_fingerprint)
                select ?,?,'AI',r.id,md5(r.identity_value) from ai_bom_declared_resources r
                where r.tenant_id=? and r.bom_id=?
                """,tenant.getId(),id,tenant.getId(),bomId);
            if(component!=null) jdbc.update("""
                delete from bom_evaluation_items i where i.job_id=? and not (
                    (i.unit_kind='SOFTWARE' and (i.unit_id=? or exists(select 1 from bom_components selected
                        where selected.tenant_id=i.tenant_id and selected.id=?
                        and selected.bom_id=(select bom_id from bom_evaluation_jobs where id=i.job_id and tenant_id=i.tenant_id)
                        and i.unit_id in (%s))))
                    or (i.unit_kind='CRYPTO' and i.unit_id=?)
                    or (i.unit_kind='AI' and (i.unit_id=? or exists(select 1 from ai_bom_declared_resources r where r.tenant_id=i.tenant_id and r.id=i.unit_id and r.bom_component_id=?))))
                """.formatted(BomSourceOccurrenceMapping.inventoryIdsSql("selected")),id,component,component,component,component,component);
            if(!"ALL".equals(mode)) {
                int skipped=jdbc.update("""
                    update bom_evaluation_items i set status='SKIPPED',outcome='UNCHANGED',evaluated_at=clock_timestamp()
                    where i.job_id=? and i.unit_kind='SOFTWARE' and exists(
                        select 1 from bom_evaluation_items previous join bom_evaluation_jobs j on j.id=previous.job_id
                        join bom_evaluation_jobs current on current.id=i.job_id
                        where j.tenant_id=current.tenant_id and j.bom_id=current.bom_id and j.status='SUCCEEDED'
                        and j.context_fingerprint=current.context_fingerprint and previous.unit_kind=i.unit_kind
                        and previous.unit_id=i.unit_id and previous.input_fingerprint=i.input_fingerprint
                        and previous.status='DONE' and previous.outcome in ('APPLICABLE','NOT_APPLICABLE','NO_MATCH'))
                    """,id);
                jdbc.update("update bom_evaluation_jobs set processed=? where id=?",skipped,id);
                event(tenant,id,"INFO","INCREMENTAL_SCOPE",skipped+" unchanged, conclusive software results reused. Unknown, AI and time-sensitive crypto evidence is re-evaluated.");
            }
            // Unmapped document entries are evidence gaps, not clean security evaluations.
            Integer gaps=jdbc.queryForObject("""
                select count(*) from bom_components c where c.tenant_id=? and c.bom_id=? and c.is_active=true and %s and (?::uuid is null or c.id=?::uuid)
                and not (%s)
                and not exists(select 1 from ai_bom_declared_resources r where r.tenant_id=c.tenant_id and r.bom_component_id=c.id)
                """.formatted(BomComponentCategorizationService.softwareTypeSql("c"),BomSourceOccurrenceMapping.supportedSql("c")),Integer.class,tenant.getId(),bomId,component,component);
            jdbc.update("update bom_evaluation_jobs set total=(select count(*) from bom_evaluation_items where job_id=?),warnings=? where id=?",id,gaps,id);
            event(tenant,id,"INFO","QUEUED","Evaluation queued; source evidence and analyst decisions are preserved.");
            if(gaps!=null && gaps>0) event(tenant,id,"WARNING","UNMAPPED_COMPONENTS",gaps+" document entries have no resolved inventory identity; applicability remains unknown.");
            return new Accepted(id,bomId);
        });
    }

    /** Administrative software-only recovery; leaves AI declarations and crypto policy evaluations untouched. */
    public Accepted enqueueSoftwareReassessment(Tenant tenant,UUID bomId,String actor) {
        return tx.execute(status -> {
            jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,0))",Object.class,tenant.getId()+":"+bomId);
            if(Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from bom_evaluation_jobs where tenant_id=? and bom_id=? and status in ('QUEUED','RUNNING'))",Boolean.class,tenant.getId(),bomId)))
                throw new ResponseStatusException(HttpStatus.CONFLICT,"An evaluation is already active for this BOM");
            Accepted accepted=enqueue(tenant,bomId,"ALL",actor,"MANUAL");
            jdbc.update("delete from bom_evaluation_items where tenant_id=? and job_id=? and unit_kind<>'SOFTWARE'",tenant.getId(),accepted.id());
            jdbc.update("update bom_evaluation_jobs set total=(select count(*) from bom_evaluation_items where job_id=?) where tenant_id=? and id=?",accepted.id(),tenant.getId(),accepted.id());
            event(tenant,accepted.id(),"INFO","SOFTWARE_REASSESSMENT","Software correlation inputs are being reassessed; AI and crypto units are excluded.");
            return accepted;
        });
    }

    public record ScopeRequest(String scope,UUID targetId,String mode) { }
    public record ScopePreview(int bomCount,long componentCount) { }
    public ScopePreview preview(Tenant tenant,ScopeRequest request) {
        var bomIds=scopeBoms(tenant,request);
        if(bomIds.size()>100) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Scope exceeds 100 active BOMs; select a narrower application scope");
        long components=0;
        for(UUID id:bomIds) components+=jdbc.queryForObject("select component_count from bom_ingestion_records where tenant_id=? and id=?",Long.class,tenant.getId(),id);
        return new ScopePreview(bomIds.size(),components);
    }
    public List<Accepted> enqueueScope(Tenant tenant,ScopeRequest request,String actor) {
        mode(request.mode());
        return tx.execute(status -> {
            var ids=scopeBoms(tenant,request);
            if(ids.size()>100) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Scope exceeds 100 active BOMs; select a narrower application scope");
            List<Accepted> jobs=new ArrayList<>();
            for(UUID id:ids) jobs.add(enqueue(tenant,id,request.mode(),actor,"MANUAL","COMPONENT".equals(request.scope())?request.targetId():null));
            return jobs;
        });
    }
    private List<UUID> scopeBoms(Tenant tenant,ScopeRequest request) {
        if("COMPONENT".equals(request.scope()) && request.targetId()!=null) return jdbc.queryForList("""
            select distinct b.id from bom_ingestion_records b where b.tenant_id=? and b.status='ACTIVE' and (
                exists(select 1 from bom_components c where c.bom_id=b.id and c.tenant_id=b.tenant_id and c.id=?)
                or exists(select 1 from bom_component_contributions x join inventory_components owned on owned.id=x.inventory_component_id and owned.tenant_id=x.tenant_id and owned.asset_id=b.asset_id where x.bom_id=b.id and x.tenant_id=b.tenant_id and x.source_id=b.source_id and x.inventory_component_id=? and x.contribution_state='SUPPORTED')
                or exists(select 1 from inventory_components c where c.sbom_upload_id=b.sbom_upload_id and c.tenant_id=b.tenant_id and c.asset_id=b.asset_id and c.id=?)
                or exists(select 1 from cbom_components c where c.source_bom_id=b.id and c.tenant_id=b.tenant_id and c.id=?)) order by b.id limit 101
            """,UUID.class,tenant.getId(),request.targetId(),request.targetId(),request.targetId(),request.targetId());
        if("TENANT".equals(request.scope())) return jdbc.queryForList("select id from bom_ingestion_records where tenant_id=? and status='ACTIVE' order by id limit 101",UUID.class,tenant.getId());
        if("APPLICATION".equals(request.scope()) && request.targetId()!=null) return jdbc.queryForList("select id from bom_ingestion_records where tenant_id=? and asset_id=? and status='ACTIVE' order by id limit 101",UUID.class,tenant.getId(),request.targetId());
        if("BOM".equals(request.scope()) && request.targetId()!=null) {activeBom(tenant,request.targetId());return List.of(request.targetId());}
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Select BOM, APPLICATION or TENANT scope");
    }
    public List<Map<String,Object>> applications(Tenant tenant) {
        return jdbc.queryForList("select distinct a.id,a.name from assets a join bom_ingestion_records b on b.asset_id=a.id and b.tenant_id=a.tenant_id where a.tenant_id=? and b.status='ACTIVE' order by a.name,a.id limit 1000",tenant.getId());
    }
    public record ApplicationStatus(int activeBomCount,List<Map<String,Object>> jobs,String lastAssessedAt) { }
    public ApplicationStatus applicationStatus(Tenant tenant,UUID applicationId) {
        Integer exists=jdbc.queryForObject("select count(*) from assets where tenant_id=? and id=? and type='APPLICATION'",Integer.class,tenant.getId(),applicationId);
        if(exists==null || exists==0) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Application not found");
        var ids=jdbc.queryForList("select id from bom_ingestion_records where tenant_id=? and asset_id=? and status='ACTIVE'",UUID.class,tenant.getId(),applicationId);
        var jobs=jdbc.queryForList("""
            select distinct on (j.bom_id) j.id,j.bom_id,j.scope_component_id,j.mode,j.status,j.phase,j.failure_code,
                j.total,j.processed,j.warnings,j.attempts,j.findings_created,j.findings_updated,
                j.created_at,j.updated_at,j.started_at,j.completed_at
            from bom_evaluation_jobs j join bom_ingestion_records b on b.id=j.bom_id and b.tenant_id=j.tenant_id
            where j.tenant_id=? and b.asset_id=? and b.status='ACTIVE' and j.scope_component_id is null
            order by j.bom_id,j.created_at desc,j.id desc
            """,tenant.getId(),applicationId);
        // A partial or component-only evaluation must not claim full application coverage.
        var completed=jdbc.queryForList("""
            select max(j.completed_at) as completed_at from bom_evaluation_jobs j
            join bom_ingestion_records b on b.id=j.bom_id and b.tenant_id=j.tenant_id
            where j.tenant_id=? and b.asset_id=? and b.status='ACTIVE' and j.scope_component_id is null
                and j.mode='ALL' and j.status='SUCCEEDED' and j.completed_at is not null
            group by j.bom_id
            """,tenant.getId(),applicationId);
        String last=null;
        if(!ids.isEmpty() && completed.size()==ids.size()) {
            last=completed.stream().map(row -> ((java.sql.Timestamp)row.get("completed_at")).toInstant())
                .min(java.time.Instant::compareTo).orElseThrow().toString();
        }
        return new ApplicationStatus(ids.size(),jobs,last);
    }

    public record ApplicationWarning(String component,String version,String identity,String reasonCode,
                                     String reason,List<String> bomTypes,long occurrences) { }
    public List<ApplicationWarning> applicationWarnings(Tenant tenant,UUID applicationId) {
        applicationStatus(tenant,applicationId); // Validate workspace ownership before exposing component evidence.
        var rows=jdbc.queryForList("""
            with latest as (
                select distinct on (j.bom_id) j.id,j.bom_id,b.bom_type
                from bom_evaluation_jobs j join bom_ingestion_records b on b.id=j.bom_id and b.tenant_id=j.tenant_id
                where j.tenant_id=? and b.asset_id=? and b.status='ACTIVE' and j.scope_component_id is null
                order by j.bom_id,j.created_at desc,j.id desc
            ), warnings as (
                select c.name,c.version,coalesce(nullif(c.purl,''),nullif(c.cpe,''),
                    concat('document:',c.group_name,':',c.name,':',c.version)) as identity,
                    'UNMAPPED_COMPONENTS' as reason_code,l.bom_type
                from latest l join bom_components c on c.bom_id=l.bom_id and c.tenant_id=?
                where c.is_active=true and %s
                    and exists(select 1 from bom_evaluation_events e where e.job_id=l.id and e.tenant_id=c.tenant_id and e.code='UNMAPPED_COMPONENTS')
                    and not (%s)
                    and not exists(select 1 from ai_bom_declared_resources r where r.tenant_id=c.tenant_id and r.bom_component_id=c.id)
                union all
                select coalesce(c.package_name,a.name,k.name,'Unavailable component'),
                    coalesce(c.version,a.version,k.library_version),
                    coalesce(nullif(c.purl,''),a.identity_value,k.component_fingerprint,concat(i.unit_kind,':',i.unit_id)),
                    case when i.outcome='NOT_EVALUATED' then 'NOT_EVALUATED' else 'UNKNOWN_APPLICABILITY' end,l.bom_type
                from latest l join bom_evaluation_items i on i.job_id=l.id and i.tenant_id=?
                left join inventory_components c on i.unit_kind='SOFTWARE' and c.id=i.unit_id and c.tenant_id=i.tenant_id
                left join ai_bom_declared_resources a on i.unit_kind='AI' and a.id=i.unit_id and a.tenant_id=i.tenant_id
                left join cbom_components k on i.unit_kind='CRYPTO' and k.id=i.unit_id and k.tenant_id=i.tenant_id
                where i.outcome in ('UNKNOWN','NOT_EVALUATED')
            )
            select min(name) as name,version,identity,reason_code,
                string_agg(distinct bom_type,',' order by bom_type) as bom_types,count(*) as occurrences
            from warnings group by identity,version,reason_code order by min(name),version,identity,reason_code
            """.formatted(BomComponentCategorizationService.softwareTypeSql("c"),BomSourceOccurrenceMapping.supportedSql("c")),tenant.getId(),applicationId,tenant.getId(),tenant.getId());
        return rows.stream().map(row -> {
            String code=(String)row.get("reason_code");
            String reason=switch(code) {
                case "UNMAPPED_COMPONENTS" -> "Document entry has no resolved inventory identity.";
                case "NOT_EVALUATED" -> "Evaluation was not performed for this component.";
                default -> "Applicability could not be determined conclusively from available identity or vulnerability evidence.";
            };
            return new ApplicationWarning((String)row.get("name"),(String)row.get("version"),(String)row.get("identity"),code,reason,
                List.of(((String)row.get("bom_types")).split(",")),((Number)row.get("occurrences")).longValue());
        }).toList();
    }

    public List<Map<String,Object>> recent(Tenant tenant) {
        return jdbc.queryForList("select id,bom_id,scope_component_id,mode,status,phase,failure_code,total,processed,warnings,attempts,findings_created,findings_updated,created_at,updated_at,started_at,completed_at from bom_evaluation_jobs where tenant_id=? order by created_at desc,id limit 100",tenant.getId());
    }

    private BomIngestionRecord activeBom(Tenant tenant,UUID id) {
        return boms.findById(id).filter(b -> b.getTenant().getId().equals(tenant.getId()) && b.getStatus()==BomStatus.ACTIVE)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,"Active BOM not found"));
    }

    public List<Map<String,Object>> list(Tenant tenant,UUID bom) {
        activeBom(tenant,bom);
        return jdbc.queryForList("select id,bom_id,scope_component_id,mode,status,phase,failure_code,total,processed,warnings,attempts,findings_created,findings_updated,created_at,updated_at,started_at,completed_at from bom_evaluation_jobs where tenant_id=? and bom_id=? order by created_at desc,id limit 30",tenant.getId(),bom);
    }
    public List<Map<String,Object>> events(Tenant tenant,UUID id,long after) {
        requireJob(tenant,id);
        if(after<=0) return jdbc.queryForList("select * from (select id,level,code,message,created_at from bom_evaluation_events where tenant_id=? and job_id=? order by id desc limit 200) recent order by id",tenant.getId(),id);
        return jdbc.queryForList("select id,level,code,message,created_at from bom_evaluation_events where tenant_id=? and job_id=? and id>? order by id limit 200",tenant.getId(),id,after);
    }
    public List<Map<String,Object>> outcomes(Tenant tenant,UUID id) {
        requireJob(tenant,id);
        return jdbc.queryForList("select unit_kind,status,outcome,count(*) as count from bom_evaluation_items where tenant_id=? and job_id=? group by unit_kind,status,outcome order by unit_kind,status,outcome",tenant.getId(),id);
    }
    private void requireJob(Tenant tenant,UUID id) {
        if(!Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from bom_evaluation_jobs where tenant_id=? and id=?)",Boolean.class,tenant.getId(),id)))
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Evaluation not found");
    }
    public void cancel(Tenant tenant,UUID id) {
        tx.executeWithoutResult(status -> {
            requireJob(tenant,id);
            int changed=jdbc.update("update bom_evaluation_jobs set status='CANCELLED',completed_at=clock_timestamp(),updated_at=clock_timestamp() where tenant_id=? and id=? and status in ('QUEUED','RUNNING')",tenant.getId(),id);
            if(changed>0) event(tenant,id,"WARNING","CANCELLED","Cancelled at a committed batch boundary; completed results are retained.");
        });
    }
    public void retry(Tenant tenant,UUID id) {
        tx.executeWithoutResult(status -> {
            requireJob(tenant,id);
            var job=jdbc.queryForMap("select bom_id,failure_code from bom_evaluation_jobs where tenant_id=? and id=?",tenant.getId(),id);
            if("INPUTS_CHANGED".equals(job.get("failure_code"))) throw new ResponseStatusException(HttpStatus.CONFLICT,"Inputs changed; start a fresh evaluation");
            jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,0))",Object.class,tenant.getId()+":"+job.get("bom_id"));
            if(Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from bom_evaluation_jobs where tenant_id=? and bom_id=? and status in ('QUEUED','RUNNING'))",Boolean.class,tenant.getId(),job.get("bom_id"))))
                throw new ResponseStatusException(HttpStatus.CONFLICT,"Another evaluation is active for this BOM");
            int changed=jdbc.update("update bom_evaluation_jobs set status='QUEUED',attempts=0,completed_at=null,next_attempt_at=now(),updated_at=clock_timestamp() where tenant_id=? and id=? and status='FAILED'",tenant.getId(),id);
            if(changed>0) event(tenant,id,"INFO","RETRY_REQUESTED","Retry queued from the last committed checkpoint.");
        });
    }
    public Map<String,Object> schedule(Tenant tenant,UUID bom) {
        activeBom(tenant,bom);
        return jdbc.queryForList("select enabled,interval_hours,mode,next_run_at from bom_evaluation_schedules where tenant_id=? and bom_id=?",tenant.getId(),bom).stream().findFirst()
                .orElse(Map.of("enabled",false,"interval_hours",24,"mode","ALL"));
    }
    public void schedule(Tenant tenant,UUID bom,Schedule schedule) {
        activeBom(tenant,bom);
        if(schedule.intervalHours()<1 || schedule.intervalHours()>8760) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Interval must be between 1 and 8760 hours");
        jdbc.update("""
            insert into bom_evaluation_schedules(tenant_id,bom_id,enabled,interval_hours,mode,next_run_at) values(?,?,?,?,?,now())
            on conflict(tenant_id,bom_id) do update set enabled=excluded.enabled,interval_hours=excluded.interval_hours,mode=excluded.mode,next_run_at=now()
            """,tenant.getId(),bom,schedule.enabled(),schedule.intervalHours(),mode(schedule.mode()));
    }
    void scheduleDue(Tenant tenant) {
        tx.executeWithoutResult(status -> {
            var due=jdbc.queryForList("select s.* from bom_evaluation_schedules s join bom_ingestion_records b on b.id=s.bom_id and b.tenant_id=s.tenant_id where s.tenant_id=? and s.enabled and s.next_run_at<=now() and b.status='ACTIVE' order by s.next_run_at for update of s skip locked limit 5",tenant.getId());
            for(var s:due) {
                enqueue(tenant,(UUID)s.get("bom_id"),(String)s.get("mode"),"scheduler","SCHEDULE");
                jdbc.update("update bom_evaluation_schedules set next_run_at=now()+interval '1 hour'*interval_hours where tenant_id=? and bom_id=?",tenant.getId(),s.get("bom_id"));
            }
        });
    }
    boolean batch(Tenant tenant) {
        final UUID[] current={null};
        try {
            tx.executeWithoutResult(status -> {
                var jobs=jdbc.queryForList("select * from bom_evaluation_jobs where tenant_id=? and status in ('QUEUED','RUNNING') and next_attempt_at<=now() order by created_at,id for update skip locked limit 1",tenant.getId());
                if(jobs.isEmpty()) return;
                var job=jobs.get(0); UUID id=(UUID)job.get("id"); current[0]=id;
                if(!Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from bom_ingestion_records where id=? and tenant_id=? and status='ACTIVE')",Boolean.class,job.get("bom_id"),tenant.getId()))) {
                    jdbc.update("update bom_evaluation_jobs set status='CANCELLED',phase='SOURCE_SUPERSEDED',completed_at=clock_timestamp(),updated_at=clock_timestamp() where id=?",id);
                    event(tenant,id,"INFO","SOURCE_SUPERSEDED","The source document is no longer current. Its evaluation history is retained; current versions are evaluated separately.");
                    return;
                }
                jdbc.queryForList("select generation from platform.intelligence_active_state where singleton=true for share nowait");
                jdbc.queryForList("select required_revision from platform.tenant_intelligence_processing where tenant_id=? for update nowait",tenant.getId());
                var bom=activeBom(tenant,(UUID)job.get("bom_id"));
                String currentContext=context(tenant);
                if(!Objects.equals(job.get("context_fingerprint"),currentContext)) {
                    // A new, untouched full evaluation may safely use the current fenced
                    // inputs. Never combine prior results/reuse with another context.
                    boolean untouched="ALL".equals(job.get("mode")) && ((Number)job.get("processed")).longValue()==0
                            && Boolean.TRUE.equals(jdbc.queryForObject("select not exists(select 1 from bom_evaluation_items where job_id=? and status<>'PENDING')",Boolean.class,id));
                    if(!untouched) throw new InputsChanged();
                    jdbc.update("update bom_evaluation_jobs set context_fingerprint=? where id=?",currentContext,id);
                    event(tenant,id,"INFO","INPUTS_REFRESHED","Current intelligence and policy inputs were captured before the first work unit; no earlier evaluation results were reused.");
                }
                jdbc.update("update bom_evaluation_jobs set status='RUNNING',started_at=coalesce(started_at,clock_timestamp()),updated_at=clock_timestamp() where id=?",id);
                // Small batches bound rollback cost; locking the job fences duplicate workers.
                var items=jdbc.queryForList("select * from bom_evaluation_items where job_id=? and status='PENDING' order by unit_kind,unit_id limit case when exists(select 1 from bom_evaluation_items a where a.job_id=? and a.status='PENDING' and a.unit_kind='AI') then 1 else 25 end",id,id);
                int unknownCount=0;
                var batchStarted=java.time.Instant.now();
                var softwareIds=items.stream().filter(i -> "SOFTWARE".equals(i.get("unit_kind"))).map(i -> (UUID)i.get("unit_id")).toList();
                if(!softwareIds.isEmpty()) software.recomputeOnSoftwareDeltaBatch(tenant.getId(),softwareIds);
                var cryptoIds=items.stream().filter(i -> "CRYPTO".equals(i.get("unit_kind"))).map(i -> (UUID)i.get("unit_id")).toList();
                if(!cryptoIds.isEmpty()) crypto.reevaluateComponents(tenant,bom,cryptoIds);
                for(var item:items) {
                    UUID unit=(UUID)item.get("unit_id"); String kind=(String)item.get("unit_kind");
                    if("AI".equals(kind) && aiWritesEnabled) {
                        var resources=jdbc.queryForList("select r.source_id,s.revision from ai_bom_declared_resources r join bom_sources s on s.id=r.source_id and s.tenant_id=r.tenant_id where r.id=? and r.tenant_id=? and r.bom_id=? and s.current_bom_id=r.bom_id",unit,tenant.getId(),bom.getId());
                        if(resources.isEmpty()) throw new InputsChanged();
                        var r=resources.get(0); ai.reconcile(tenant,unit,(UUID)r.get("source_id"),((Number)r.get("revision")).longValue());
                        // Reconciler owns its idempotent transaction. Fence its source after it
                        // returns, then commit the checkpoint. AI batches contain one unit to
                        // avoid holding a share lock across another REQUIRES_NEW reconciliation.
                        if(jdbc.queryForList("select id from bom_sources where tenant_id=? and id=? and revision=? and current_bom_id=? for share",tenant.getId(),r.get("source_id"),r.get("revision"),bom.getId()).isEmpty()) throw new InputsChanged();
                    }
                    String outcome="AI".equals(kind)?(aiWritesEnabled?"DECLARATION_RECONCILED":"NOT_EVALUATED"):"POLICY_EVALUATED";
                    if("AI".equals(kind) && aiWritesEnabled && Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from ai_bom_correlation_gaps where tenant_id=? and declared_resource_id=? and resolved_at is null)",Boolean.class,tenant.getId(),unit))) outcome="UNKNOWN";
                    if("SOFTWARE".equals(kind)) {
                        outcome=jdbc.queryForObject("select case when count(*) filter(where applicability_state='APPLICABLE')>0 then 'APPLICABLE' when count(*)=0 then 'NO_MATCH' when bool_and(applicability_state='NOT_APPLICABLE') then 'NOT_APPLICABLE' else 'UNKNOWN' end from component_vulnerability_states where tenant_id=? and component_id=?",String.class,tenant.getId(),unit);
                    }
                    if("NO_MATCH".equals(outcome)) {
                        String purl=jdbc.queryForObject("select purl from inventory_components where tenant_id=? and id=?",String.class,tenant.getId(),unit);
                        if(!BomCorrelationStatus.exactPackage(purl)) outcome="UNKNOWN";
                    }
                    if("UNKNOWN".equals(outcome)||"NOT_EVALUATED".equals(outcome)) unknownCount++;
                    if("SOFTWARE".equals(kind)) jdbc.update("update bom_evaluation_items set input_fingerprint=(select "+BomCorrelationStatus.fingerprintSql("c")+" from inventory_components c where c.id=? and c.tenant_id=?) where job_id=? and unit_kind=? and unit_id=?",unit,tenant.getId(),id,kind,unit);
                    jdbc.update("update bom_evaluation_items set status='DONE',outcome=?,evaluated_at=clock_timestamp() where job_id=? and unit_kind=? and unit_id=?",outcome,id,kind,unit);
                }
                long[] softwareCounts=changedFindings(tenant,"findings","component_id","updated_at",softwareIds,batchStarted);
                long[] cryptoCounts=changedFindings(tenant,"cbom_risk_findings","cbom_component_id","last_seen_at",cryptoIds,batchStarted);
                jdbc.update("update bom_evaluation_jobs set findings_created=findings_created+?,findings_updated=findings_updated+? where id=?",softwareCounts[0]+cryptoCounts[0],softwareCounts[1]+cryptoCounts[1],id);
                jdbc.update("update bom_evaluation_jobs set processed=processed+?,warnings=warnings+?,phase=?,updated_at=clock_timestamp(),attempts=0 where id=?",items.size(),unknownCount,items.isEmpty()?"FINALIZING":items.get(items.size()-1).get("unit_kind"),id);
                if(unknownCount>0) event(tenant,id,"WARNING","UNKNOWN_APPLICABILITY",unknownCount+" work units lack a conclusive applicability result; no clean result is inferred.");
                if(!items.isEmpty()) event(tenant,id,"SUCCESS","BATCH_COMMITTED",items.size()+" work units evaluated; checkpoint saved.");
                Integer pending=jdbc.queryForObject("select count(*) from bom_evaluation_items where job_id=? and status='PENDING'",Integer.class,id);
                if(pending!=null && pending==0) {
                    var resolved=sourcePackages.resolveCompletedSources(tenant,id);
                    if(!resolved.isEmpty()) {
                        jdbc.update("update bom_evaluation_jobs set warnings=greatest(0,warnings-?) where tenant_id=? and id=?",resolved.size(),tenant.getId(),id);
                        for(var source:resolved) event(tenant,id,"INFO","SOURCE_PACKAGE_RESOLVED",
                            "Source component "+source.componentId()+" belongs to "+source.owningPackage()+"; "+source.dependencies()+" retained BOM dependency identities were evaluated. Dependency findings are retained; this is not a source-code security clearance.");
                    }
                    crypto.refreshSoftwareReadiness(tenant,bom.getAssetId());
                    jdbc.update("update bom_evaluation_jobs set status='SUCCEEDED',phase='COMPLETED',completed_at=clock_timestamp(),updated_at=clock_timestamp() where id=?",id);
                    event(tenant,id,"SUCCESS","COMPLETED","Evaluation completed. Unknown applicability and evidence gaps are not a clean security result.");
                    if(findingAutomation!=null)findingAutomation.triggered(tenant,com.prototype.vulnwatch.automation.FindingAutomationPolicy.Trigger.SBOM_EVALUATED);
                }
            });
        } catch(RuntimeException failure) {
            if(current[0]==null) throw failure;
            tx.executeWithoutResult(status -> {
                if (lockUnavailable(failure)) {
                    int waiting=jdbc.update("update bom_evaluation_jobs set status='QUEUED',phase='WAITING_FOR_INPUTS',failure_code=null,next_attempt_at=clock_timestamp()+interval '30 seconds',updated_at=clock_timestamp() where id=? and tenant_id=? and status in ('RUNNING','QUEUED')",current[0],tenant.getId());
                    if(waiting>0) event(tenant,current[0],"WARNING","INPUTS_BUSY","Waiting for another intelligence or inventory transaction to finish. Pending work is retained; this wait does not consume a failure attempt.");
                    return;
                }
                int changed=jdbc.update("update bom_evaluation_jobs set attempts=attempts+1,status=case when attempts>=2 then 'FAILED' else 'QUEUED' end,next_attempt_at=now()+interval '30 seconds',updated_at=clock_timestamp(),completed_at=case when attempts>=2 then clock_timestamp() else null end where id=? and tenant_id=? and status in ('RUNNING','QUEUED')",current[0],tenant.getId());
                if(changed>0) {
                    String code=failure instanceof InputsChanged?"INPUTS_CHANGED":"BATCH_FAILED";
                    if(failure instanceof InputsChanged) jdbc.update("update bom_evaluation_jobs set status='FAILED',failure_code=?,completed_at=clock_timestamp() where id=?",code,current[0]);
                    else jdbc.update("update bom_evaluation_jobs set failure_code=? where id=?",code,current[0]);
                    event(tenant,current[0],"ERROR",code,failure instanceof InputsChanged
                            ?"Intelligence, policy or inventory inputs changed. Start a fresh evaluation; committed history is retained."
                            :"Batch rolled back; pending work is retained. Error category: "+failure.getClass().getSimpleName());
                }
            });
        }
        return current[0]!=null;
    }
    private long[] changedFindings(Tenant tenant,String table,String componentColumn,String updatedColumn,List<UUID> ids,java.time.Instant since) {
        if(ids.isEmpty()) return new long[]{0,0};
        // Table and column arguments are internal constants; all values remain bound parameters.
        var named=new org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate(jdbc);
        var counts=named.queryForMap("select count(*) filter(where created_at>=:since) as created, count(*) filter(where created_at<:since and "+updatedColumn+">=:since) as updated from "+table+" where tenant_id=:tenant and "+componentColumn+" in (:ids)",
                Map.of("since",java.sql.Timestamp.from(since),"tenant",tenant.getId(),"ids",ids));
        return new long[]{((Number)counts.get("created")).longValue(),((Number)counts.get("updated")).longValue()};
    }

    private static boolean lockUnavailable(Throwable failure) {
        for(Throwable cause=failure;cause!=null;cause=cause.getCause()) {
            if(cause instanceof java.sql.SQLException sql && "55P03".equals(sql.getSQLState())) return true;
        }
        return false;
    }

    private static final class InputsChanged extends IllegalStateException { }

    private String context(Tenant tenant) {
        // Invalidate reuse on publication, tenant inventory/policy changes, evaluator release,
        // or the UTC date (expiry-based decisions must not be reused indefinitely).
        String revision=jdbc.queryForObject("select coalesce(generation::text,'0') from platform.intelligence_active_state where singleton=true",String.class);
        String inputs=jdbc.queryForObject("select coalesce(required_revision::text,'0') from platform.tenant_intelligence_processing where tenant_id=?",String.class,tenant.getId());
        String policy=jdbc.queryForObject("select md5(coalesce(string_agg(to_jsonb(p)::text,',' order by p.id),'')) from risk_policies p where tenant_id=?",String.class,tenant.getId());
        var rules=rulePackages.effective(tenant);
        return "bom-evaluator-2:"+revision+":"+inputs+":"+policy+":"+rules.digest()+":"+rules.parametersJson()+":"+java.time.LocalDate.now(java.time.ZoneOffset.UTC);
    }

    private void event(Tenant tenant,UUID job,String level,String code,String message) {
        jdbc.update("insert into bom_evaluation_events(tenant_id,job_id,level,code,message,created_at) values(?,?,?,?,?,clock_timestamp())",tenant.getId(),job,level,code,message);
    }
}
