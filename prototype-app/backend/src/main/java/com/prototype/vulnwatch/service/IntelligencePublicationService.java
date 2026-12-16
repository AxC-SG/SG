package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import jakarta.persistence.EntityManager;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Array;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.ResultSetExtractor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/** Immutable review evidence and PostgreSQL-owned, atomic asynchronous publication. */
@Service
public class IntelligencePublicationService {
    private static final String SCHEDULED_PUBLISHER = "scheduled-intelligence-publisher";

    @org.springframework.beans.factory.annotation.Autowired(required=false)
    private IntelligencePublicationProgressService progress;
    @org.springframework.beans.factory.annotation.Autowired
    private IntelligenceReleaseRoutingService releaseRouting;
    @Value("${app.intelligence.scheduled-auto-publication.enabled:false}")
    private boolean scheduledAutoPublicationEnabled;
    private static final Map<String,String> ARTIFACT_TABLES=Map.of(
            "TARGET","platform.vulnerability_targets","RULE","platform.vulnerability_rules","CONFIG","platform.vulnerability_config_expr","OSV","platform.osv_advisories","EQUIVALENCE","platform.advisory_equivalences");
    private static final Set<String> RESTORABLE=Set.of("platform.vulnerabilities","platform.vulnerability_targets","platform.vulnerability_rules",
            "platform.vulnerability_config_expr","platform.vulnerability_intel_observations","platform.vulnerability_intel_summary",
            "platform.vulnerability_intel_summary_sources","platform.vulnerability_intel_relations","platform.vex_assertions",
            "public.github_security_advisories","platform.osv_advisories","platform.advisory_equivalences","platform.intelligence_canonical_redirects","platform.intelligence_identifiers");
    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final ObservationIngestionService observations;
    private final VexAssertionService vex;
    private final EntityManager entities;
    private final BackgroundTaskExecutionPolicy background;
    private final TransactionTemplate transactions;

    public IntelligencePublicationService(JdbcTemplate jdbc,ObjectMapper mapper,ObservationIngestionService observations,
            VexAssertionService vex,EntityManager entities,BackgroundTaskExecutionPolicy background,PlatformTransactionManager manager) {
        this.jdbc=jdbc;this.mapper=mapper;this.observations=observations;this.vex=vex;this.entities=entities;this.background=background;
        transactions=new TransactionTemplate(manager);
        transactions.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        transactions.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
    }

    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    @Transactional
    public Map<String,Object> createCandidate(List<UUID> runs,String actor) {
        if(runs==null || runs.isEmpty() || runs.size()>200 || runs.stream().anyMatch(Objects::isNull)) throw bad("Select between one and 200 completed feed runs");
        for(UUID run:runs) {
            if(!Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from platform.sync_runs where id=? and run_scope='PLATFORM_VULNERABILITY' and tenant_id is null and lower(status) in ('completed','success') and sync_type not like 'EOL_%')",Boolean.class,run))) throw bad("Select successful completed intelligence runs");
        }
        UUID id=UUID.randomUUID();
        UUID base=activeRelease();
        jdbc.update(connection -> {
            var statement=connection.prepareStatement("insert into platform.intelligence_candidates(id,base_release_id,selected_run_ids,normalization_policy,created_by) values(?,?,?,?,?)");
            statement.setObject(1,id);statement.setObject(2,base);statement.setArray(3,connection.createArrayOf("uuid",runs.toArray()));
            statement.setString(4,IntelligenceStagingService.POLICY_VERSION);statement.setString(5,actor);return statement;
        });
        enqueue("BUILD",id,null,null,null,base,actor);
        audit("CANDIDATE_CREATED",actor,id,null,"{}");
        return candidate(id);
    }

    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    @Transactional(readOnly=true,isolation=org.springframework.transaction.annotation.Isolation.REPEATABLE_READ)
    public Map<String,Object> candidate(UUID id) {
        var rows=jdbc.queryForList("select * from platform.intelligence_candidates where id=?",id);
        if(rows.isEmpty()) throw missing();
        return apiRow(rows.get(0));
    }
    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    @Transactional(readOnly=true,isolation=org.springframework.transaction.annotation.Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> records(UUID id,int page,int size) {
        int bounded=Math.max(1,Math.min(200,size));
        return jdbc.queryForList("select id,sync_run_id,kind,external_id,canonical_id,source_system,payload,validation from platform.intelligence_candidate_evidence where candidate_id=? order by id limit ? offset ?",id,bounded,(long)Math.max(0,page)*bounded).stream().map(this::apiRow).toList();
    }
    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    @Transactional(readOnly=true)
    public List<Map<String,Object>> releases(int page,int size) {
        int bounded=Math.max(1,Math.min(200,size));
        return jdbc.queryForList("select * from platform.intelligence_releases where status='PUBLISHED' order by generation desc limit ? offset ?",bounded,(long)Math.max(0,page)*bounded).stream().map(this::apiRow).toList();
    }
    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    @Transactional
    public Map<String,Object> publish(UUID candidate,String digest,UUID base,String key,String actor) {
        if(key==null || key.isBlank() || key.length()>200 || digest==null || !digest.matches("[a-f0-9]{64}")) throw bad("Reviewed digest and idempotency key are required");
        jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,72839))",Object.class,key);
        var existing=jdbc.queryForList("select * from platform.intelligence_publication_outbox where idempotency_key=?",key);
        if(!existing.isEmpty()) {
            var job=existing.get(0);
            if(!candidate.equals(job.get("candidate_id")) || !Objects.equals(digest,job.get("expected_digest")) || !Objects.equals(base,job.get("expected_base_release")))
                throw conflict("Idempotency key belongs to a different approval");
            return apiRow(job);
        }
        var row=lockedCandidate(candidate);
        if(!"READY".equals(row.get("status"))) throw conflict("Candidate is not ready for publication");
        if(!Objects.equals(digest,row.get("digest")) || !Objects.equals(base,row.get("base_release_id")) || !Objects.equals(base,activeRelease()))
            throw conflict("Candidate digest or base release changed; rebuild and review the candidate");
        validatePackageInputs(candidate);
        UUID job=enqueue("PUBLISH",candidate,null,key,digest,base,actor);
        jdbc.update("update platform.intelligence_candidates set status='PUBLICATION_QUEUED' where id=?",candidate);
        audit("PUBLICATION_QUEUED", actor, candidate, null, publicationApprovalDetail(candidate, actor));
        return apiRow(jdbc.queryForMap("select * from platform.intelligence_publication_outbox where id=?",job));
    }

    /** Package evidence is an explicit publication input, not an implicit live lookup. */
    private void validatePackageInputs(UUID candidate) {
        if(!Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from platform.intelligence_candidate_records where candidate_id=? and source_system='deps-dev')",Boolean.class,candidate))) return;
        if(!Boolean.TRUE.equals(jdbc.queryForObject("select to_regclass('platform.package_advisory_staging') is not null",Boolean.class))) throw conflict("PACKAGE_EVIDENCE_UNAVAILABLE");
        var dependencies=jdbc.queryForList("""
            select distinct staging.snapshot_id,snapshot.package_id,snapshot.payload->'advisories' as advisory_evidence from platform.intelligence_candidate_records record
            left join platform.package_advisory_staging staging on staging.run_id=record.sync_run_id
            left join platform.package_evidence_snapshots snapshot on snapshot.id=staging.snapshot_id
            where record.candidate_id=? and record.source_system='deps-dev'
            """,candidate);
        for(var dependency:dependencies) {
            if(dependency.get("snapshot_id")==null || dependency.get("package_id")==null) throw conflict("PACKAGE_EVIDENCE_UNAVAILABLE");
            var current=jdbc.queryForList("select publication.snapshot_id,publication.withdrawn,snapshot.payload->'advisories' as advisory_evidence from platform.package_publications publication join platform.package_evidence_snapshots snapshot on snapshot.id=publication.snapshot_id where publication.package_id=? for share of publication",dependency.get("package_id"));
            if(current.isEmpty() || Boolean.TRUE.equals(current.get(0).get("withdrawn")) || !Objects.equals(advisoryEvidence(dependency.get("advisory_evidence")),advisoryEvidence(current.get(0).get("advisory_evidence")))) throw conflict("PACKAGE_EVIDENCE_CHANGED");
        }
    }

    private Map<String,JsonNode> advisoryEvidence(Object value) {
        var result=new java.util.TreeMap<String,JsonNode>();
        if(value!=null) for(JsonNode advisory:parse(value.toString())) result.put(advisory.path("advisoryKey").path("id").asText(),advisory);
        return result;
    }

    private String publicationApprovalDetail(UUID candidate, String actor) {
        if (SCHEDULED_PUBLISHER.equals(actor)) return json(Map.of("approvalMode", "SCHEDULED"));
        var waits = jdbc.query("""
                select r.id, greatest(0, extract(epoch from (statement_timestamp() - r.completed_at)) * 1000)::bigint
                from platform.intelligence_candidates c join platform.sync_runs r on r.id=any(c.expanded_run_ids)
                where c.id=? and r.completed_at is not null order by r.started_at,r.id
                """, (rs, index) -> Map.of("runId", rs.getObject(1, UUID.class), "waitMillis", rs.getLong(2)), candidate);
        return json(Map.of("approvalMode", "OWNER_REVIEW", "feedReviewWait", waits));
    }
    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    @Transactional
    public Map<String,Object> reject(UUID candidate,String reason,String actor) {
        if(reason==null || reason.isBlank() || reason.length()>2000) throw bad("A rejection reason is required");
        var row=lockedCandidate(candidate);
        if(!Set.of("READY","BUILDING","FAILED").contains(row.get("status"))) throw conflict("Candidate cannot be rejected in its current state");
        jdbc.update("update platform.intelligence_candidates set status='REJECTED',rejection_reason=? where id=?",reason,candidate);
        audit("CANDIDATE_REJECTED",actor,candidate,null,json(Map.of("reason",reason)));
        return candidate(candidate);
    }
    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    @Transactional
    public Map<String,Object> withdraw(UUID release,String key,String actor) {
        if(key==null || key.isBlank() || key.length()>200) throw bad("An idempotency key is required");
        jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,72839))",Object.class,key);
        var existing=jdbc.queryForList("select * from platform.intelligence_publication_outbox where idempotency_key=?",key);
        if(!existing.isEmpty()) {
            if(!release.equals(existing.get(0).get("release_id")) || !"WITHDRAW".equals(existing.get(0).get("kind"))) throw conflict("Idempotency key belongs to another request");
            return apiRow(existing.get(0));
        }
        if(!release.equals(activeRelease())) throw conflict("Only the active release can be withdrawn");
        UUID id=enqueue("WITHDRAW",null,release,key,null,release,actor);
        return apiRow(jdbc.queryForMap("select * from platform.intelligence_publication_outbox where id=?",id));
    }

    @Scheduled(fixedDelayString="${app.intelligence.publication-poll-ms:3000}")
    public void poll() {
        if(!background.allowsBackgroundTask("intelligence.publication")) return;
        TenantContext.runAsPlatform(() -> {
            if (scheduledAutoPublicationEnabled) {
                transactions.executeWithoutResult(status -> advanceScheduledPublication());
            }
            // The row lock is the durable ownership fence. A process crash rolls the
            // publication and job acknowledgement back together, leaving PENDING work.
            for(int i=0;i<3;i++) {
                UUID job = transactions.execute(status -> jdbc.query("""
                        select id from platform.intelligence_publication_outbox
                        where status='PENDING' and kind<>'FANOUT' and visible_at<=now()
                          and (? or kind<>'PUBLISH' or actor is distinct from ?)
                        order by created_at,id for update skip locked limit 1
                        """, (rs, row) -> rs.getObject(1, UUID.class),
                        scheduledAutoPublicationEnabled, SCHEDULED_PUBLISHER).stream().findFirst().orElse(null));
                if(job==null) break;
                try { transactions.executeWithoutResult(status -> process(job)); }
                catch(RuntimeException failure) {
                    if(failure instanceof IntelligencePublicationProgressService.ControlInterrupt) continue;
                    if(progress!=null) {
                        UUID failedCandidate=jdbc.queryForObject("select candidate_id from platform.intelligence_publication_outbox where id=?",UUID.class,job);
                        progress.event(failedCandidate,"ERROR","Publication attempt failed; catalog changes rolled back");
                    }
                    transactions.executeWithoutResult(status -> {
                        boolean terminal=failure instanceof ResponseStatusException;
                        jdbc.update("update platform.intelligence_publication_outbox set attempt_count=attempt_count+1,status=case when ? or attempt_count>=2 then 'FAILED' else 'PENDING' end,visible_at=now()+interval '30 seconds',last_error=? where id=? and status='PENDING'",terminal,safeError(failure),job);
                        jdbc.update("update platform.intelligence_candidates set error_code=?,status=case when (select status from platform.intelligence_publication_outbox where id=?)='FAILED' then 'FAILED' else status end where id=(select candidate_id from platform.intelligence_publication_outbox where id=?)",safeError(failure),job,job);
                    });
                }
            }
        });
    }

    /** One correlated daily release; persisted candidates survive worker restarts. */
    private void advanceScheduledPublication() {
        jdbc.queryForObject("select pg_advisory_xact_lock(741926582)", Object.class);
        String actor=SCHEDULED_PUBLISHER;
        var pending=jdbc.queryForList("select * from platform.intelligence_candidates where created_by=? and status in ('BUILDING','READY','PUBLICATION_QUEUED') order by created_at limit 1",actor);
        if(!pending.isEmpty()) {
            var candidate=pending.get(0);
            if("READY".equals(candidate.get("status"))) {
                if (!scheduledCandidateContainsOnlyEligibleRuns((UUID) candidate.get("id"))) {
                    jdbc.update("update platform.intelligence_candidates set status='FAILED',error_code='SCHEDULED_SCOPE_REVIEW_REQUIRED' where id=?",
                            candidate.get("id"));
                    return;
                }
                if(Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from platform.intelligence_candidate_records where candidate_id=? and validation<>'VALID')",Boolean.class,candidate.get("id")))) {
                    jdbc.update("update platform.intelligence_candidates set status='FAILED',error_code='SCHEDULED_VALIDATION_FAILED' where id=?",candidate.get("id"));
                    return;
                }
                if(!Objects.equals(candidate.get("base_release_id"),activeRelease())) {
                    jdbc.update("update platform.intelligence_candidates set status='FAILED',error_code='STALE_BASE_RELEASE' where id=?",candidate.get("id"));
                    return;
                }
                publish((UUID)candidate.get("id"),(String)candidate.get("digest"),(UUID)candidate.get("base_release_id"),"scheduled:"+candidate.get("id"),actor);
            }
            return;
        }
        // Close yesterday's collection window only when every enabled catalog feed succeeded.
        var selected=jdbc.queryForList("""
                select r.id from platform.intelligence_feed_schedules f
                left join lateral (
                  select s.* from platform.sync_runs s
                  where s.sync_type=f.sync_type and s.tenant_id is null
                    and s.run_scope='PLATFORM_VULNERABILITY'
                    and s.metadata_json::jsonb->>'scheduleOccurrence' is not null
                    and coalesce(s.metadata_json::jsonb->>'publicationMode','') <> 'MANUAL'
                    and coalesce(s.metadata_json::jsonb->>'triggerMode','') not in ('full','profile_baseline')
                    and coalesce(s.metadata_json::jsonb->>'importScopeKey','default') = 'default'
                    and s.started_at>=date_trunc('day',now() at time zone 'UTC') at time zone 'UTC'-interval '1 day'
                    and s.started_at<date_trunc('day',now() at time zone 'UTC') at time zone 'UTC'
                  order by s.started_at desc limit 1
                ) r on true
                where f.enabled and f.sync_type not like 'EOL_%' and f.sync_type<>'NVD_FULL'
                    and f.import_profile_id is null
                """
        );
        if(selected.isEmpty() || selected.stream().anyMatch(row -> row.get("id")==null)) return;
        var ids=selected.stream().map(row -> (UUID)row.get("id")).toList();
        for(UUID id:ids) {
            if(!Boolean.TRUE.equals(jdbc.queryForObject("select lower(status) in ('completed','success') from platform.sync_runs where id=?",Boolean.class,id))) return;
        }
        // Never let continuity expansion silently approve a manual/full predecessor.
        for(UUID id:ids) {
            if(Boolean.TRUE.equals(jdbc.queryForObject("""
                    select exists(select 1 from platform.sync_runs r join platform.sync_runs chosen on chosen.id=?
                    where replace(r.sync_type,'_FULL','')=replace(chosen.sync_type,'_FULL','')
                    and coalesce(chosen.metadata_json::jsonb->>'importScopeKey','default')=coalesce(r.metadata_json::jsonb->>'importScopeKey','default')
                    and r.started_at<=chosen.started_at and lower(r.status) in ('completed','success')
                    and r.run_scope='PLATFORM_VULNERABILITY' and r.tenant_id is null
                    and (r.sync_type='NVD_FULL' or r.metadata_json::jsonb->>'scheduleOccurrence' is null
                        or r.metadata_json::jsonb->>'publicationMode'='MANUAL'
                        or r.metadata_json::jsonb->>'triggerMode' in ('full','profile_baseline'))
                    and not exists(select 1 from platform.intelligence_published_runs p where p.sync_run_id=r.id))
                    """,Boolean.class,id))) return;
        }
        boolean unpublished=ids.stream().anyMatch(id -> !Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from platform.intelligence_published_runs where sync_run_id=?)",Boolean.class,id)));
        if(unpublished) createCandidate(ids,actor);
    }

    private boolean scheduledCandidateContainsOnlyEligibleRuns(UUID candidate) {
        return Boolean.TRUE.equals(jdbc.queryForObject("""
                select not exists (
                    select 1 from platform.intelligence_candidates c
                    cross join lateral unnest(c.selected_run_ids || c.expanded_run_ids) included(run_id)
                    left join platform.sync_runs r on r.id=included.run_id
                    where c.id=? and (r.id is null or lower(r.status) not in ('completed','success')
                        or r.run_scope is distinct from 'PLATFORM_VULNERABILITY' or r.tenant_id is not null
                        or r.sync_type='NVD_FULL' or r.metadata_json::jsonb->>'scheduleOccurrence' is null
                        or coalesce(r.metadata_json::jsonb->>'publicationMode','')='MANUAL'
                        or coalesce(r.metadata_json::jsonb->>'triggerMode','') in ('full','profile_baseline')
                        or coalesce(r.metadata_json::jsonb->>'importScopeKey','default')<>'default')
                )
                """, Boolean.class, candidate));
    }

    private void process(UUID id) {
        var jobs=jdbc.queryForList("select * from platform.intelligence_publication_outbox where id=? and status='PENDING' for update skip locked",id);
        if(jobs.isEmpty()) return;
        var job=jobs.get(0);
        UUID progressCandidate=(UUID)job.get("candidate_id");
        if ("PUBLISH".equals(job.get("kind")) && SCHEDULED_PUBLISHER.equals(job.get("actor"))) {
            if (!scheduledAutoPublicationEnabled) return;
            if (!scheduledCandidateContainsOnlyEligibleRuns(progressCandidate)) {
                throw conflict("SCHEDULED_SCOPE_REVIEW_REQUIRED");
            }
        }
        if(progress!=null && progress.held(progressCandidate)) return;
        if(progress!=null) progress.update(progressCandidate,"STARTING",0,0,0);
        if(progress!=null && progressCandidate!=null) {
            org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                new org.springframework.transaction.support.TransactionSynchronization() {
                    @Override public void afterCompletion(int status) {
                        progress.event(progressCandidate,status==STATUS_COMMITTED?"SUCCESS":"WARNING",
                            status==STATUS_COMMITTED?"Job committed":"Attempt rolled back; no partial catalog published");
                    }
                });
        }
        if("BUILD".equals(job.get("kind"))) build((UUID)job.get("candidate_id"));
        else apply(job);
        jdbc.update("update platform.intelligence_publication_outbox set status='COMPLETED',completed_at=now(),last_error=null where id=?",id);
    }

    private void build(UUID id) {
        var candidate=lockedCandidate(id);
        if(!"BUILDING".equals(candidate.get("status"))) return;
        if(!Objects.equals(candidate.get("base_release_id"),activeRelease())) throw conflict("STALE_BASE_RELEASE");
        UUID[] selected=uuidArray(candidate.get("selected_run_ids"));
        for(UUID run:selected) {
            Boolean valid=jdbc.queryForObject("select exists(select 1 from platform.sync_runs where id=? and lower(status) in ('completed','success') and run_scope='PLATFORM_VULNERABILITY' and tenant_id is null and sync_type not like 'EOL_%')",Boolean.class,run);
            if(!Boolean.TRUE.equals(valid)) throw bad("Candidate selection contains an incomplete, failed, or unsupported run");
        }
        // Continuity is conservative: include all successful unpublished predecessors
        // for selected sources. Absence from any incremental run never deletes data.
        var eligibleRuns=jdbc.queryForList("""
                    select r.id from platform.sync_runs r
                    where lower(r.status) in ('completed','success')
                      and r.run_scope='PLATFORM_VULNERABILITY' and r.tenant_id is null
                      and not exists(select 1 from platform.intelligence_published_runs p where p.sync_run_id=r.id)
                      and exists(select 1 from platform.sync_runs chosen where chosen.id=any(?) and
                        replace(chosen.sync_type,'_FULL','')=replace(r.sync_type,'_FULL','')
                        and coalesce(chosen.metadata_json::jsonb->>'importScopeKey','default')=coalesce(r.metadata_json::jsonb->>'importScopeKey','default')
                        and r.started_at<=chosen.started_at)
                    order by r.started_at,r.id
                """,UUID.class,candidate.get("selected_run_ids"));
        // Sort only bounded pages, never the full payload-bearing baseline. Run order
        // and source record order remain deterministic for review and application.
        for(UUID run:eligibleRuns) {
            long cursor=0;
            while(true) {
                Long end=jdbc.queryForObject("""
                    select max(id) from (select id from platform.intelligence_staged_records
                    where sync_run_id=? and id>? order by id limit 1000) page
                    """,Long.class,run,cursor);
                if(end==null)break;
                jdbc.update("""
                with invalid_canonicals as materialized (
                    select distinct canonical_id from platform.intelligence_staged_records
                    where sync_run_id=? and kind='OBSERVATION' and validation<>'VALID' and canonical_id is not null
                )
                insert into platform.intelligence_candidate_records(candidate_id,staged_record_id,sync_run_id,kind,external_id,canonical_id,source_system,payload,validation,payload_is_reference)
                select ?,s.id,s.sync_run_id,s.kind,s.external_id,s.canonical_id,s.source_system,'{}'::jsonb,
                    case when s.validation='VALID' and invalid.canonical_id is not null
                         then 'INVALID_CANONICAL_RECORD' else s.validation end,true
                from platform.intelligence_staged_records s
                left join invalid_canonicals invalid on invalid.canonical_id=s.canonical_id
                where s.sync_run_id=? and s.id>? and s.id<=?
                order by s.id
                """,run,id,run,cursor,end);
                cursor=end;
            }
        }
        jdbc.update("""
                update platform.intelligence_candidates set expanded_run_ids=coalesce(
                 (select array_agg(r.id order by r.id) from platform.sync_runs r
                  where lower(r.status) in ('completed','success') and r.run_scope='PLATFORM_VULNERABILITY' and r.tenant_id is null
                   and not exists(select 1 from platform.intelligence_published_runs p where p.sync_run_id=r.id)
                   and exists(select 1 from platform.sync_runs chosen where chosen.id=any(?) and
                     replace(chosen.sync_type,'_FULL','')=replace(r.sync_type,'_FULL','')
                     and coalesce(chosen.metadata_json::jsonb->>'importScopeKey','default')=coalesce(r.metadata_json::jsonb->>'importScopeKey','default')
                     and r.started_at<=chosen.started_at)),'{}') where id=?
                """,candidate.get("selected_run_ids"),id);
        var report=jdbc.queryForMap("""
                select count(*) records,count(distinct canonical_id) canonical_records,
                 count(*) filter(where validation<>'VALID') exclusions,
                 count(*) filter(where kind='TARGET') affected_product_rules,
                 count(*) filter(where kind='OBSERVATION') observations,
                 count(*) filter(where kind='WITHDRAW_SOURCE') withdrawals,
                 count(*) filter(where kind='OBSERVATION')-count(distinct (canonical_id,source_system)) filter(where kind='OBSERVATION') merged_observations
                from platform.intelligence_candidate_records where candidate_id=?
                """,id);
        report=new LinkedHashMap<>(report);
        report.putAll(jdbc.queryForMap("""
                select count(distinct c.canonical_id) filter(where v.id is null or v.intelligence_withdrawn) canonical_additions,
                 count(distinct c.canonical_id) filter(where v.id is not null and not v.intelligence_withdrawn) canonical_changes,
                 count(*) filter(where c.kind='TARGET' and c.payload->>'constraint_type'='NONE') rules_without_version_constraints,
                 count(*) filter(where c.kind='ALIAS' and c.validation='VALID') verified_aliases,
                 count(*) filter(where c.validation='AMBIGUOUS_ALIAS') quarantined_aliases
                from platform.intelligence_candidate_evidence c left join platform.vulnerabilities v on v.id=c.canonical_id where c.candidate_id=?
                """,id));
        for(var source:jdbc.queryForList("select c.source_system,max(r.completed_at)::text fetched_at from platform.intelligence_candidate_records c join platform.sync_runs r on r.id=c.sync_run_id where c.candidate_id=? and c.kind='OBSERVATION' group by c.source_system",id))
            report.put("source_freshness."+source.get("source_system"),source.get("fetched_at"));
        String digest=digest(id);
        jdbc.update("update platform.intelligence_candidates set digest=?,quality_report=?::jsonb,status='READY',error_code=null where id=?",digest,json(report),id);
    }

    private void apply(Map<String,Object> job) {
        var state=jdbc.queryForMap("select release_id,generation from platform.intelligence_active_state where singleton=true for update");
        UUID base=(UUID)state.get("release_id");
        if(!Objects.equals(base,job.get("expected_base_release"))) throw conflict("STALE_BASE_RELEASE");
        UUID candidate=(UUID)job.get("candidate_id");
        boolean withdrawal="WITHDRAW".equals(job.get("kind"));
        String digest;
        if(!withdrawal) {
            var row=lockedCandidate(candidate);
            validatePackageInputs(candidate);
            digest=digest(candidate);
            if(!"PUBLICATION_QUEUED".equals(row.get("status")) || !Objects.equals(job.get("expected_digest"),digest)
                    || !Objects.equals(row.get("digest"),digest) || !IntelligenceStagingService.POLICY_VERSION.equals(row.get("normalization_policy"))) throw conflict("REVIEWED_CONTENT_CHANGED");
        } else digest=hex(("withdraw:"+base).getBytes(StandardCharsets.UTF_8));
        UUID release=UUID.randomUUID();
        long generation=((Number)state.get("generation")).longValue()+1;
        UUID restores=withdrawal ? jdbc.queryForObject("select predecessor_id from platform.intelligence_releases where id=?",UUID.class,base) : null;
        jdbc.update("insert into platform.intelligence_releases(id,candidate_id,predecessor_id,restores_release_id,generation,digest,actor,kind) values(?,?,?,?,?,?,?,?)",
                release,candidate,base,restores,generation,digest,job.get("actor"),withdrawal ? "WITHDRAWAL" : "PUBLICATION");
        jdbc.queryForObject("select set_config('app.intelligence_release_id',?,true)",String.class,release.toString());
        try(var scope=IntelligenceWriteContext.publication()) {
            if(withdrawal) restore(base);
            else applyRecords(candidate);
            entities.flush();
            entities.clear();
        }
        if(progress!=null && candidate!=null) progress.activationFence(candidate);
        if (releaseRouting != null) releaseRouting.capture(release, base);
        jdbc.update("update platform.intelligence_releases set status='PUBLISHED' where id=?",release);
        jdbc.update("update platform.intelligence_active_state set release_id=?,generation=? where singleton=true",release,generation);
        if(!withdrawal) {
            jdbc.update("insert into platform.intelligence_published_runs(sync_run_id,release_id) select unnest(expanded_run_ids),? from platform.intelligence_candidates where id=? on conflict do nothing",release,candidate);
            jdbc.update("update platform.intelligence_candidates set status='PUBLISHED',published_release_id=?,error_code=null where id=?",release,candidate);
        }
        enqueue("FANOUT",candidate,release,"fanout:"+release,null,null,(String)job.get("actor"));
        audit(withdrawal ? "RELEASE_WITHDRAWN" : "RELEASE_PUBLISHED",(String)job.get("actor"),candidate,release,"{}");
        jdbc.update("update platform.intelligence_publication_outbox set result_release_id=? where id=?",release,job.get("id"));
    }

    private void applyRecords(UUID candidate) {
        long after=0;
        long processed=0;
        long total=progress==null ? 0L : jdbc.queryForObject("select count(*) from platform.intelligence_candidate_records where candidate_id=? and validation='VALID'",Long.class,candidate);
        if(progress!=null) progress.update(candidate,"APPLYING_RECORDS",0,total,0);
        while(true) {
            var rows=jdbc.queryForList("select * from platform.intelligence_candidate_evidence where candidate_id=? and id>? and validation='VALID' order by id limit 100",candidate,after);
            if(rows.isEmpty()) break;
            // Bound memory to this page. Only plain artefacts can share resolutions:
            // ALIAS (and any future non-artefact handler) may change redirects.
            Map<UUID,UUID> artifactCanonicals=new HashMap<>();
            for(int position=0;position<rows.size();position++) {
                var row=rows.get(position);
                after=((Number)row.get("id")).longValue();
                UUID original=(UUID)row.get("canonical_id");
                UUID canonical;
                if(ARTIFACT_TABLES.containsKey((String)row.get("kind"))) {
                    canonical=original==null ? null : artifactCanonicals.computeIfAbsent(original,this::resolveCanonical);
                } else {
                    artifactCanonicals.clear();
                    canonical=resolveCanonical(original);
                }
                int applied=1;
                if("TARGET".equals(row.get("kind"))) {
                    var payloads=new ArrayList<JsonNode>();
                    JsonNode first=preparedPayload(row,canonical);payloads.add(first);
                    long payloadCharacters=first.toString().length();
                    Set<String> columns=new TreeSet<>();first.fieldNames().forEachRemaining(columns::add);
                    Set<String> keys=new HashSet<>();keys.add(first.path("id").asText());
                    for(int next=position+1;next<rows.size();next++) {
                        var following=rows.get(next);
                        if(!"TARGET".equals(following.get("kind")))break;
                        UUID followingId=(UUID)following.get("canonical_id");
                        UUID resolved=followingId==null?null:artifactCanonicals.computeIfAbsent(followingId,this::resolveCanonical);
                        var payload=preparedPayload(following,resolved);
                        Set<String> nextColumns=new TreeSet<>();payload.fieldNames().forEachRemaining(nextColumns::add);
                        String key=payload.path("id").asText();
                        long characters=payload.toString().length();
                        if(key.isBlank() || keys.contains(key) || !columns.equals(nextColumns) || payloadCharacters+characters>1_000_000)break;
                        payloadCharacters+=characters;
                        keys.add(key);payloads.add(payload);
                    }
                    if(payloads.size()>1) {
                        upsertTargets(payloads,columns);applied=payloads.size();
                        after=((Number)rows.get(position+applied-1).get("id")).longValue();
                        position+=applied-1;
                    } else applyRecord(row,canonical);
                } else applyRecord(row,canonical);
                entities.flush();
                entities.clear();
                processed+=applied;
            }
            if(progress!=null) progress.update(candidate,"APPLYING_RECORDS",processed,total,after);
        }
        if(progress!=null) progress.update(candidate,"REFRESHING_ASSERTIONS",processed,total,after);
        UUID afterVulnerability=null;
        while(true) {
            var ids=afterVulnerability==null
                    ? jdbc.queryForList("select distinct canonical_id from platform.intelligence_candidate_records where candidate_id=? and canonical_id is not null order by canonical_id limit 100",UUID.class,candidate)
                    : jdbc.queryForList("select distinct canonical_id from platform.intelligence_candidate_records where candidate_id=? and canonical_id>? order by canonical_id limit 100",UUID.class,candidate,afterVulnerability);
            if(ids.isEmpty()) break;
            vex.refreshAssertionsForVulnerabilityIdsDetailed(ids);
            afterVulnerability=ids.get(ids.size()-1);entities.flush();entities.clear();
        }
        if(Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from platform.intelligence_candidate_records where candidate_id=? and kind='VEX_REBUILD')",Boolean.class,candidate))) {
            afterVulnerability=null;
            while(true) {
                var ids=afterVulnerability==null
                        ? jdbc.queryForList("select distinct vulnerability_id from platform.vulnerability_targets where vulnerability_id is not null order by vulnerability_id limit 100",UUID.class)
                        : jdbc.queryForList("select distinct vulnerability_id from platform.vulnerability_targets where vulnerability_id>? order by vulnerability_id limit 100",UUID.class,afterVulnerability);
                if(ids.isEmpty()) break;
                vex.refreshAssertionsForVulnerabilityIdsDetailed(ids);afterVulnerability=ids.get(ids.size()-1);entities.flush();entities.clear();
            }
        }
    }

    private void applyRecord(Map<String,Object> row,UUID canonical) {
        String kind=(String)row.get("kind");
        JsonNode payload=preparedPayload(row,canonical);
        if(ARTIFACT_TABLES.containsKey(kind)) { upsert(ARTIFACT_TABLES.get(kind),payload); return; }
        switch(kind) {
            case "OBSERVATION" -> {
                Vulnerability initial=new Vulnerability();initial.setId(canonical);initial.setExternalId((String)row.get("external_id"));
                if(!Objects.equals(canonical,row.get("canonical_id"))) initial.setExternalId(jdbc.queryForObject("select external_id from platform.vulnerabilities where id=?",String.class,canonical));
                initial.setSource(VulnerabilitySource.NVD);initial.setTitle(initial.getExternalId());initial.setSeverity("UNKNOWN");
                insertCanonical(initial);
                if (!Set.of("epss", "kev").contains(payload.path("sourceSystem").asText()))
                    jdbc.update("update platform.vulnerabilities set intelligence_withdrawn=false where id=? and intelligence_withdrawn",canonical);
                ((com.fasterxml.jackson.databind.node.ObjectNode)payload).put("externalId",initial.getExternalId());
                try { observations.upsertObservation(mapper.treeToValue(payload,VulnerabilityIntelligenceService.ObservationUpsertRequest.class)); }
                catch(java.io.IOException failure) { throw new IllegalStateException("Invalid prepared observation",failure); }
            }
            case "REPLACE_TARGETS" -> {
                JsonNode sources=payload.isArray() ? payload : payload.path("sources");
                String sourceRecord=payload.isArray() ? null : payload.path("sourceRecordId").asText(null);
                replaceTargets(canonical, sources, sourceRecord);
            }
            case "REPLACE_RULES" -> jdbc.update("delete from platform.vulnerability_rules where vulnerability_id=?",canonical);
            case "REPLACE_CONFIG" -> jdbc.update("delete from platform.vulnerability_config_expr where vulnerability_id=?",canonical);
            case "METADATA" -> {
                if(!payload.isObject()) throw new IllegalStateException("Invalid metadata row");
                List<String> assignments = new ArrayList<>();
                payload.fieldNames().forEachRemaining(column -> {
                    if(!column.matches("[a-z_][a-z_0-9]*")) throw new IllegalStateException("Invalid prepared column");
                    assignments.add(column + "=prepared." + column);
                });
                if (!assignments.isEmpty()) {
                    jdbc.update("update platform.vulnerabilities set " + String.join(",", assignments)
                            + " from jsonb_populate_record(null::platform.vulnerabilities,?::jsonb) prepared"
                            + " where vulnerabilities.id=?", payload.toString(), canonical);
                }
            }
            case "ALIAS" -> consolidateAlias(canonical,payload.path("identifier").asText());
            case "ALIAS_RELATIONSHIP" -> { /* One advisory may support multiple distinct CVEs. */ }
            case "WITHDRAW_SOURCE" -> withdrawSource(canonical,payload.path("source").asText(),payload.path("sourceRecordId").asText());
            case "VEX_REBUILD" -> { /* Rebuilt once from the fully prepared approved targets below. */ }
            default -> throw new IllegalStateException("Unsupported staged artefact: "+kind);
        }
    }

    private void replaceTargets(UUID canonical, JsonNode sources, String sourceRecord) {
        List<String> normalizedSources = new ArrayList<>();
        sources.forEach(source -> normalizedSources.add(source.asText()));
        if (normalizedSources.isEmpty()) return;
        String[] sourceKeys = normalizedSources.toArray(String[]::new);
        int batchSize = 250;
        while (true) {
            // Start from the indexed vulnerability scope. A semijoin from VEX
            // can repeatedly scan unpublished targets while their statistics
            // still describe the previous generation.
            var obsolete = jdbc.queryForList("""
                    select id from platform.vulnerability_targets
                    where vulnerability_id=? and source=any(?::text[])
                      and (?::text is null or source_record_id=?)
                    limit ?
                    """, UUID.class, canonical, sourceKeys, sourceRecord, sourceRecord, batchSize);
            if (obsolete.isEmpty()) return;
            UUID[] ids = obsolete.toArray(UUID[]::new);
            jdbc.update("delete from platform.vex_assertions where target_id=any(?::uuid[])", (Object) ids);
            jdbc.update("delete from platform.vulnerability_targets where id=any(?::uuid[])", (Object) ids);
            if (obsolete.size() < batchSize) return;
        }
    }

    private UUID resolveCanonical(UUID id) {
        if(id==null) return null;
        var seen=new HashSet<UUID>();
        while(seen.add(id)) {
            var next=jdbc.queryForList("select canonical_id from platform.intelligence_canonical_redirects where id=?",UUID.class,id);
            if(next.isEmpty()) return id;id=next.get(0);
        }
        throw new IllegalStateException("Canonical redirect cycle");
    }
    private void consolidateAlias(UUID canonical,String identifier) {
        var previous=jdbc.queryForList("select canonical_id from platform.intelligence_identifiers where identifier=?",UUID.class,identifier);
        for(UUID old:previous) {
            old=resolveCanonical(old);
            if(old.equals(canonical)) continue;
            var external=jdbc.queryForList("select external_id from platform.vulnerabilities where id=?",String.class,old);
            if(external.stream().anyMatch(value -> value.startsWith("CVE-"))) throw conflict("AMBIGUOUS_ALIAS");
            jdbc.update("delete from platform.vex_assertions where vulnerability_id=?",old);
            jdbc.update("delete from platform.vulnerability_intel_relations where from_observation_id in (select b.id from platform.vulnerability_intel_observations b join platform.vulnerability_intel_observations a on a.vulnerability_id=? and a.source_system=b.source_system and a.source_record_id=b.source_record_id where b.vulnerability_id=?) or to_observation_id in (select b.id from platform.vulnerability_intel_observations b join platform.vulnerability_intel_observations a on a.vulnerability_id=? and a.source_system=b.source_system and a.source_record_id=b.source_record_id where b.vulnerability_id=?)",canonical,old,canonical,old);
            jdbc.update("delete from platform.vulnerability_intel_observations b using platform.vulnerability_intel_observations a where a.vulnerability_id=? and b.vulnerability_id=? and a.source_system=b.source_system and a.source_record_id=b.source_record_id",canonical,old);
            for(String table:List.of("vulnerability_intel_observations","vulnerability_targets","vulnerability_rules","vulnerability_config_expr"))
                jdbc.update("update platform."+table+" set vulnerability_id=? where vulnerability_id=?",canonical,old);
            jdbc.update("delete from platform.vulnerability_intel_summary_sources where vulnerability_id=?",old);
            jdbc.update("delete from platform.vulnerability_intel_summary where vulnerability_id=?",old);
            jdbc.update("update platform.vulnerabilities set intelligence_withdrawn=true where id=?",old);
            UUID release=jdbc.queryForObject("select current_setting('app.intelligence_release_id')::uuid",UUID.class);
            jdbc.update("insert into platform.intelligence_canonical_redirects(id,canonical_id,release_id) values(?,?,?) on conflict(id) do update set canonical_id=excluded.canonical_id,release_id=excluded.release_id",old,canonical,release);
            jdbc.update("update platform.intelligence_identifiers set canonical_id=? where canonical_id=?",canonical,old);
        }
        jdbc.update("insert into platform.intelligence_identifiers(identifier,canonical_id) values(?,?) on conflict(identifier) do update set canonical_id=excluded.canonical_id",identifier,canonical);
        entities.clear();summaryRefresh(canonical);
    }

    private void withdrawSource(UUID canonical,String source,String sourceRecord) {
        jdbc.update("delete from platform.vex_assertions where observation_id in (select id from platform.vulnerability_intel_observations where vulnerability_id=? and source_system=? and source_record_id=?) or target_id in (select id from platform.vulnerability_targets where vulnerability_id=? and source=? and source_record_id=?)",canonical,source,sourceRecord,canonical,source,sourceRecord);
        jdbc.update("delete from platform.vulnerability_intel_relations where from_observation_id in (select id from platform.vulnerability_intel_observations where vulnerability_id=? and source_system=? and source_record_id=?) or to_observation_id in (select id from platform.vulnerability_intel_observations where vulnerability_id=? and source_system=? and source_record_id=?)",canonical,source,sourceRecord,canonical,source,sourceRecord);
        jdbc.update("delete from platform.vulnerability_intel_observations where vulnerability_id=? and source_system=? and source_record_id=?",canonical,source,sourceRecord);
        jdbc.update("delete from platform.vulnerability_targets where vulnerability_id=? and source=? and source_record_id=?",canonical,source,sourceRecord);
        jdbc.update("delete from platform.vulnerability_intel_summary_sources where vulnerability_id=?",canonical);
        jdbc.update("delete from platform.vulnerability_intel_summary where vulnerability_id=?",canonical);
        entities.clear();
        var remaining=jdbc.queryForObject("select count(*) from platform.vulnerability_intel_observations where vulnerability_id=?",Integer.class,canonical);
        if(remaining==0) jdbc.update("update platform.vulnerabilities set intelligence_withdrawn=true where id=?",canonical);
        else summaryRefresh(canonical);
    }
    @org.springframework.beans.factory.annotation.Autowired
    private VulnerabilityIntelSummaryService summaries;
    private void summaryRefresh(UUID canonical) {
        Vulnerability value=entities.find(Vulnerability.class,canonical);
        if(value!=null) summaries.mergeCanonicalAndRefresh(value);
    }

    private void insertCanonical(Vulnerability vulnerability) {
        String row=json(IntelligenceEntityCodec.row(vulnerability));
        // The BEFORE INSERT journal fires even when ON CONFLICT skips the insert.
        jdbc.update("""
                insert into platform.vulnerabilities
                select (jsonb_populate_record(null::platform.vulnerabilities,?::jsonb)).*
                where not exists(select 1 from platform.vulnerabilities where id=?)
                on conflict(id) do nothing
                """, row, vulnerability.getId());
    }
    private void restore(UUID withdrawn) {
        long before=Long.MAX_VALUE;
        while(true) {
            var rows=jdbc.queryForList("select * from platform.intelligence_release_changes where release_id=? and id<? order by id desc limit 100",withdrawn,before);
            if(rows.isEmpty()) break;
            for(var row:rows) {
                before=((Number)row.get("id")).longValue();
                String table=row.get("table_schema")+"."+row.get("table_name");
                if(!RESTORABLE.contains(table)) throw new IllegalStateException("Unrecognized release artefact");
                if("platform.intelligence_identifiers".equals(table)) {
                    if(row.get("previous_value")==null) jdbc.update("delete from platform.intelligence_identifiers where identifier=?",parse(row.get("new_value")).path("identifier").asText());
                    else upsert(table,parse(row.get("previous_value")));
                }
                else if(row.get("previous_value")==null && "platform.vulnerabilities".equals(table))
                    jdbc.update("update platform.vulnerabilities set intelligence_withdrawn=true where id=?",row.get("row_id"));
                else if(row.get("previous_value")==null) jdbc.update("delete from "+table+" where id=?",row.get("row_id"));
                else upsert(table,parse(row.get("previous_value")));
            }
        }
    }
    private void upsert(String table,JsonNode row) {
        if(!RESTORABLE.contains(table)) throw new IllegalStateException("Unrecognized intelligence artefact");
        String key="platform.intelligence_identifiers".equals(table) ? "identifier" : "id";
        var fields=new ArrayList<String>();row.fieldNames().forEachRemaining(column -> {
            if(!column.matches("[a-z_][a-z_0-9]*")) throw new IllegalStateException("Invalid prepared column");
            if(!key.equals(column)) fields.add("\""+column+"\"=excluded.\""+column+"\"");
        });
        jdbc.update("insert into "+table+" select (jsonb_populate_record(null::"+table+",?::jsonb)).* on conflict("+key+") do update set "+String.join(",",fields),row.toString());
    }
    private JsonNode preparedPayload(Map<String,Object> row,UUID canonical) {
        JsonNode payload=parse(row.get("payload"));
        // Legacy reviewed OSV snapshots may encode optional source fields as JSON
        // null. Adapt only the storage row; keep the frozen evidence/digest intact.
        if("OSV".equals(row.get("kind")) && payload.isObject()) {
            var object=(com.fasterxml.jackson.databind.node.ObjectNode)payload;
            if(payload.path("affected_ranges").isNull() || payload.path("affected_ranges").isMissingNode()) object.putArray("affected_ranges");
            if(payload.path("summary").isNull() || payload.path("summary").isMissingNode()) object.put("summary",payload.path("osv_id").asText());
        }
        if(canonical!=null && payload.isObject() && payload.has("vulnerability_id"))
            ((com.fasterxml.jackson.databind.node.ObjectNode)payload).put("vulnerability_id",canonical.toString());
        return payload;
    }
    private void upsertTargets(List<JsonNode> payloads,Set<String> columns) {
        var assignments=new ArrayList<String>();
        for(String column:columns) {
            if(!column.matches("[a-z_][a-z_0-9]*"))throw new IllegalStateException("Invalid prepared column");
            if(!"id".equals(column))assignments.add("\""+column+"\"=excluded.\""+column+"\"");
        }
        var values=mapper.createArrayNode();payloads.forEach(values::add);
        jdbc.update("""
            insert into platform.vulnerability_targets
            select (jsonb_populate_record(null::platform.vulnerability_targets,item.value)).*
            from jsonb_array_elements(?::jsonb) with ordinality item(value,position)
            order by item.position
            on conflict(id) do update set
            """+String.join(",",assignments),values.toString());
    }

    private String digest(UUID candidate) {
        MessageDigest hash;
        try { hash=MessageDigest.getInstance("SHA-256"); } catch(java.security.NoSuchAlgorithmException failure) { throw new IllegalStateException(failure); }
        hash.update(IntelligenceStagingService.POLICY_VERSION.getBytes(StandardCharsets.UTF_8));
        var header=jdbc.queryForMap("select base_release_id,expanded_run_ids from platform.intelligence_candidates where id=?",candidate);
        hash.update(String.valueOf(header.get("base_release_id")).getBytes(StandardCharsets.UTF_8));
        for(UUID run:uuidArray(header.get("expanded_run_ids"))) hash.update(run.toString().getBytes(StandardCharsets.UTF_8));
        // Bound the planner's join/sort input as well as the JDBC fetch buffer.
        // A streaming cursor alone still permits a whole-catalog hash join and
        // external sort of payloads. Hash the identical id-ordered byte stream.
        long[] cursor={0};
        while(true) {
            long previous=cursor[0];
            jdbc.query(connection -> {
                var statement=connection.prepareStatement("""
                        with page as materialized (
                            select * from platform.intelligence_candidate_records
                            where candidate_id=? and id>? order by id limit 1000
                        )
                        select c.sync_run_id,c.kind,c.external_id,c.canonical_id,c.source_system,
                            (case when c.payload_is_reference then s.payload else c.payload end)::text,
                            c.validation,c.id
                        from page c left join platform.intelligence_staged_records s
                            on c.payload_is_reference and s.id=c.staged_record_id order by c.id
                        """);
                statement.setObject(1,candidate);statement.setLong(2,previous);statement.setFetchSize(1000);return statement;
            },(org.springframework.jdbc.core.RowCallbackHandler) row -> {
                for(int i=1;i<=7;i++) { byte[] value=String.valueOf(row.getObject(i)).getBytes(StandardCharsets.UTF_8);hash.update(java.nio.ByteBuffer.allocate(4).putInt(value.length).array());hash.update(value); }
                cursor[0]=row.getLong(8);
            });
            if(cursor[0]==previous)break;
            if(progress!=null) progress.update(candidate,"VALIDATING_DIGEST",0,0,cursor[0]);
        }
        return HexFormat.of().formatHex(hash.digest());
    }
    private UUID activeRelease() { return jdbc.queryForObject("select release_id from platform.intelligence_active_state where singleton=true",UUID.class); }
    private Map<String,Object> lockedCandidate(UUID id) {
        var rows=jdbc.queryForList("select * from platform.intelligence_candidates where id=? for update",id);
        if(rows.isEmpty()) throw missing();return rows.get(0);
    }
    private UUID enqueue(String kind,UUID candidate,UUID release,String key,String digest,UUID base,String actor) {
        UUID id=UUID.randomUUID();
        jdbc.update("insert into platform.intelligence_publication_outbox(id,kind,candidate_id,release_id,idempotency_key,expected_digest,expected_base_release,actor) values(?,?,?,?,?,?,?,?)",id,kind,candidate,release,key,digest,base,actor);return id;
    }
    private void audit(String action,String actor,UUID candidate,UUID release,String detail) {
        jdbc.update("insert into platform.intelligence_audit_events(id,action,actor,candidate_id,release_id,detail) values(?,?,?,?,?,?::jsonb)",UUID.randomUUID(),action,actor,candidate,release,detail);
    }
    private Map<String,Object> apiRow(Map<String,Object> row) {
        Map<String,Object> result=new LinkedHashMap<>();row.forEach((key,value) -> {
            if(value instanceof Array array) { try { value=array.getArray(); } catch(java.sql.SQLException failure) { throw new IllegalStateException(failure); } }
            else if(value!=null && value.getClass().getName().equals("org.postgresql.util.PGobject")) value=parse(value);
            result.put(key,value);
        });return result;
    }
    private UUID[] uuidArray(Object value) {
        try { return (UUID[])((Array)value).getArray(); } catch(java.sql.SQLException failure) { throw new IllegalStateException(failure); }
    }
    private JsonNode parse(Object value) {
        try { return mapper.readTree(value.toString()); } catch(java.io.IOException failure) { throw new IllegalStateException("Invalid intelligence evidence",failure); }
    }
    private String json(Object value) {
        try { return mapper.writeValueAsString(value); } catch(java.io.IOException failure) { throw new IllegalStateException("Invalid intelligence evidence",failure); }
    }
    private static String hex(byte[] value) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value)); }
        catch(java.security.NoSuchAlgorithmException failure) { throw new IllegalStateException(failure); }
    }
    private static String safeError(RuntimeException failure) { return failure instanceof ResponseStatusException status ? status.getReason() : "PUBLICATION_RETRY_REQUIRED"; }
    private static ResponseStatusException conflict(String message) { return new ResponseStatusException(HttpStatus.CONFLICT,message); }
    private static ResponseStatusException bad(String message) { return new ResponseStatusException(HttpStatus.BAD_REQUEST,message); }
    private static ResponseStatusException missing() { return new ResponseStatusException(HttpStatus.NOT_FOUND,"Intelligence candidate not found"); }
}
