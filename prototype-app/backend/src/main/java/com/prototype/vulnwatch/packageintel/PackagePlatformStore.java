package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/** All tables here are platform-owned public evidence, never tenant assets or usage. */
@Service
public class PackagePlatformStore {
    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final TransactionTemplate tx;
    @org.springframework.beans.factory.annotation.Value("${app.package-intelligence.fetch-gap-ms:5000}")
    private long fetchGapMs=5000;
    public PackagePlatformStore(@Qualifier("platformJdbcTemplate") JdbcTemplate jdbc,ObjectMapper mapper) {
        this.jdbc=jdbc;this.mapper=mapper;
        tx=new TransactionTemplate(new DataSourceTransactionManager(Objects.requireNonNull(jdbc.getDataSource())));
        tx.setTimeout(10);
    }
    public boolean ready() { return Boolean.TRUE.equals(jdbc.queryForObject("select to_regclass('platform.package_intelligence_settings') is not null",Boolean.class)); }
    public boolean enabled() { return ready() && Boolean.TRUE.equals(jdbc.queryForObject("select enabled from platform.package_intelligence_settings where singleton",Boolean.class)); }
    public boolean graphs() { return Boolean.TRUE.equals(jdbc.queryForObject("select graph_enabled from platform.package_intelligence_settings where singleton",Boolean.class)); }
    public record TenantPublication(UUID tenantId,long eventId,UUID packageId,UUID afterComponent,UUID lease) { }
    public TenantPublication claimTenantPublication(UUID tenantId) {
        return tx.execute(status -> {
            jdbc.update("insert into platform.package_tenant_publication_cursors(tenant_id) values(?) on conflict do nothing",tenantId);
            var rows=jdbc.queryForList("select * from platform.package_tenant_publication_cursors where tenant_id=? and (lease_until is null or lease_until<=now()) for update skip locked",tenantId);
            if(rows.isEmpty()) return null;
            var row=rows.get(0);Long event=(Long)row.get("active_outbox_id");UUID packageId=(UUID)row.get("active_package_id");
            if(event==null) {
                var events=jdbc.queryForList("""
                    select o.id,o.package_id from platform.package_publication_outbox o
                    join platform.package_demand_subscriptions s on s.package_id=o.package_id and s.tenant_id=?
                    where o.id>? order by o.id limit 1
                    """,tenantId,row.get("last_outbox_id"));
                if(events.isEmpty()) return null;
                event=((Number)events.get(0).get("id")).longValue();packageId=(UUID)events.get(0).get("package_id");
            }
            UUID lease=UUID.randomUUID();
            jdbc.update("update platform.package_tenant_publication_cursors set active_outbox_id=?,active_package_id=?,lease_id=?,lease_until=now()+interval '2 minutes' where tenant_id=?",event,packageId,lease,tenantId);
            return new TenantPublication(tenantId,event,packageId,(UUID)row.get("after_component"),lease);
        });
    }
    public void checkpointTenantPublication(TenantPublication item,UUID after,boolean complete) {
        jdbc.update("""
            update platform.package_tenant_publication_cursors set
            last_outbox_id=case when ? then active_outbox_id else last_outbox_id end,
            active_outbox_id=case when ? then null else active_outbox_id end,
            active_package_id=case when ? then null else active_package_id end,
            after_component=?,lease_id=null,lease_until=null
            where tenant_id=? and active_outbox_id=? and lease_id=? and lease_until>now()
            """,complete,complete,complete,complete?null:after,item.tenantId(),item.eventId(),item.lease());
    }
    public UUID demand(PackageCoordinate c) {
        return tx.execute(status -> {
            UUID proposed=UUID.randomUUID();
            UUID id=jdbc.queryForObject("""
                insert into platform.package_identities(id,system,name,version) values(?,?,?,?)
                on conflict(system,name,version) do update set name=excluded.name returning id
                """,UUID.class,proposed,c.system(),c.name(),c.version());
            jdbc.update("""
                insert into platform.package_fetch_jobs(package_id) values(?) on conflict(package_id) do update
                set state='PENDING',available_at=now(),attempts=0,error_code=null,updated_at=now()
                where package_fetch_jobs.error_code is distinct from 'WITHDRAWN' and
                (package_fetch_jobs.state='CANCELLED' or (package_fetch_jobs.state in ('COMPLETED','NOT_FOUND','FAILED')
                and package_fetch_jobs.updated_at < now()-interval '6 hours')
                or (package_fetch_jobs.state='COMPLETED' and exists(
                  select 1 from platform.package_publications publication join platform.package_evidence_snapshots snapshot on snapshot.id=publication.snapshot_id
                  cross join platform.package_intelligence_settings settings where publication.package_id=package_fetch_jobs.package_id
                  and not publication.withdrawn and coalesce(snapshot.payload->'graphRequested','false'::jsonb) is distinct from to_jsonb(settings.graph_enabled))))
                """,id);
            return id;
        });
    }
    public void subscribe(UUID packageId,UUID tenantId) {
        tx.executeWithoutResult(status->{
            jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,78923102))",Object.class,tenantId.toString());
            boolean existing=Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from platform.package_demand_subscriptions where tenant_id=? and package_id=?)",Boolean.class,tenantId,packageId));
            if(!existing && Objects.requireNonNullElse(jdbc.queryForObject("select count(*) from platform.package_demand_subscriptions s join platform.package_fetch_jobs j on j.package_id=s.package_id where s.tenant_id=? and j.state in ('PENDING','FETCHING')",Long.class,tenantId),0L)>=1000)
                throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS,"Tenant package queue is full; retry after current requests complete");
            jdbc.update("insert into platform.package_tenant_admission(tenant_id) values(?) on conflict do nothing",tenantId);
            jdbc.update("insert into platform.package_demand_subscriptions(package_id,tenant_id) values(?,?) on conflict do nothing",packageId,tenantId);
            jdbc.update("update platform.package_fetch_jobs set state='PENDING',available_at=now(),updated_at=now() where package_id=? and state='CANCELLED' and error_code='NO_AUTHORIZED_DEMAND'",packageId);
        });
    }
    public List<UUID> subscribers(UUID packageId,UUID after) {
        return jdbc.queryForList("select tenant_id from platform.package_demand_subscriptions where package_id=? and (?::uuid is null or tenant_id>?::uuid) order by tenant_id limit 200",UUID.class,packageId,after,after);
    }
    public record Work(UUID packageId,UUID lease,PackageCoordinate coordinate,int attempts,boolean graphRequested) { }
    public Work claim() {
        return tx.execute(status -> {
            // Global bounded concurrency and serial admission across worker instances.
            jdbc.queryForObject("select pg_advisory_xact_lock(78923101)",Object.class);
            if(!enabled()) return null;
            if(!Boolean.TRUE.equals(jdbc.queryForObject("select next_fetch_at<=now() from platform.package_intelligence_settings where singleton",Boolean.class))) return null;
            Integer fetching=jdbc.queryForObject("select count(*) from platform.package_fetch_jobs where state='FETCHING' and lease_until>now()",Integer.class);
            if(fetching!=null && fetching>=2) return null;
            jdbc.update("update platform.package_fetch_jobs set state='FAILED',error_code='LEASE_RETRY_EXHAUSTED',lease_id=null,lease_until=null where state='FETCHING' and lease_until<now() and attempts>=4");
            var rows=jdbc.queryForList("""
                select j.package_id,j.attempts,p.system,p.name,p.version from platform.package_fetch_jobs j
                join platform.package_identities p on p.id=j.package_id
                left join platform.package_demand_subscriptions subscription on subscription.package_id=j.package_id
                left join platform.package_tenant_admission admission on admission.tenant_id=subscription.tenant_id
                where (j.state='PENDING' and j.available_at<=now()) or (j.state='FETCHING' and j.lease_until<now())
                order by case when admission.tenant_id is null then 1 else 0 end,admission.last_dispatched_at nulls last,j.updated_at,j.package_id for update of j skip locked limit 1
                """);
            if(rows.isEmpty()) return null;
            var row=rows.get(0);UUID id=(UUID)row.get("package_id"),lease=UUID.randomUUID();
            jdbc.update("update platform.package_fetch_jobs set state='FETCHING',lease_id=?,lease_until=now()+interval '3 minutes',attempts=attempts+1,updated_at=now() where package_id=?",lease,id);
            jdbc.update("update platform.package_tenant_admission set last_dispatched_at=now() where tenant_id in (select tenant_id from platform.package_demand_subscriptions where package_id=?)",id);
            jdbc.update("update platform.package_intelligence_settings set next_fetch_at=now()+(? * interval '1 millisecond') where singleton",Math.max(0,fetchGapMs));
            return new Work(id,lease,new PackageCoordinate((String)row.get("system"),(String)row.get("name"),(String)row.get("version")),((Number)row.get("attempts")).intValue()+1,graphs());
        });
    }
    public void publish(Work work,JsonNode payload) {
        String json=payload.toString(),digest=sha256(json);
        tx.executeWithoutResult(status -> {
            var held=jdbc.queryForList("select package_id from platform.package_fetch_jobs where package_id=? and lease_id=? and state='FETCHING' and lease_until>now() for update",work.packageId(),work.lease());
            if(held.isEmpty() || !enabled()) return;
            if(work.graphRequested()!=graphs()){deferAuthorization(work);return;}
            UUID snapshot=jdbc.queryForObject("""
                insert into platform.package_evidence_snapshots(id,package_id,digest,payload) values(?,?,?,?::jsonb)
                on conflict(package_id,digest) do update set digest=excluded.digest returning id
                """,UUID.class,UUID.randomUUID(),work.packageId(),digest,json);
            var old=jdbc.queryForList("select snapshot_id,withdrawn from platform.package_publications where package_id=?",work.packageId());
            boolean changed=old.isEmpty() || !snapshot.equals(old.get(0).get("snapshot_id")) || Boolean.TRUE.equals(old.get(0).get("withdrawn"));
            jdbc.update("""
                insert into platform.package_publications(package_id,snapshot_id,published_at,checked_at) values(?,?,now(),now())
                on conflict(package_id) do update set snapshot_id=excluded.snapshot_id,checked_at=now(),
                published_at=case when package_publications.snapshot_id is distinct from excluded.snapshot_id or package_publications.withdrawn then now() else package_publications.published_at end,
                withdrawn=false
                """,work.packageId(),snapshot);
            if(changed) jdbc.update("insert into platform.package_publication_outbox(package_id,snapshot_id,kind) values(?,?,'PUBLISH')",work.packageId(),snapshot);
            jdbc.update("update platform.package_fetch_jobs set state='COMPLETED',lease_id=null,lease_until=null,error_code=null,updated_at=now() where package_id=? and lease_id=? and lease_until>now()",work.packageId(),work.lease());
        });
    }
    public void deferAuthorization(Work work) {
        jdbc.update("update platform.package_fetch_jobs set state='PENDING',available_at=now()+interval '30 seconds',attempts=greatest(0,attempts-1),lease_id=null,lease_until=null where package_id=? and lease_id=? and lease_until>now()",work.packageId(),work.lease());
    }
    public void cancel(Work work) {
        jdbc.update("update platform.package_fetch_jobs set state='CANCELLED',lease_id=null,lease_until=null,error_code='NO_AUTHORIZED_DEMAND',updated_at=now() where package_id=? and lease_id=? and lease_until>now()",work.packageId(),work.lease());
    }
    public void fail(Work work,int code) {fail(work,new DepsDevClient.ProviderFailure(code));}
    public void fail(Work work,DepsDevClient.ProviderFailure failure) {
        int code=failure.status;
        boolean terminal=code==404 || code==413 || code==422 || work.attempts()>=4 || failure.retryAfterSeconds>604800;
        long backoff=Math.min(3600,30L*(1L<<Math.min(work.attempts(),6)))+java.util.concurrent.ThreadLocalRandom.current().nextInt(20);
        long seconds=Math.max(backoff,Math.min(604800,failure.retryAfterSeconds));
        tx.executeWithoutResult(status->{
            int changed=jdbc.update("""
                update platform.package_fetch_jobs set state=?,error_code=?,available_at=now()+(? * interval '1 second'),
                lease_id=null,lease_until=null,updated_at=now() where package_id=? and lease_id=? and state='FETCHING' and lease_until>now()
                """,code==404?"NOT_FOUND":terminal?"FAILED":"PENDING","PROVIDER_"+code,seconds,work.packageId(),work.lease());
            if(changed>0 && (code==429 || code>=500)) jdbc.update("""
                update platform.package_intelligence_settings set consecutive_failures=consecutive_failures+1,
                next_fetch_at=greatest(next_fetch_at,now()+(case when ?>0 then ? when ?=429 then 60 when consecutive_failures>=2 then 60 else 0 end * interval '1 second')) where singleton
                """,failure.retryAfterSeconds,Math.min(604800,failure.retryAfterSeconds),code);
            if(changed>0 && failure.retryAfterSeconds>604800) {
                jdbc.update("update platform.package_intelligence_settings set enabled=false,actor='provider-backoff',updated_at=now() where singleton");
                jdbc.update("insert into platform.package_intelligence_audit(action,actor,details) values('PROVIDER_BACKOFF_REQUIRES_REVIEW','provider-backoff','{}')");
            }
        });
    }
    public record Published(UUID snapshotId,Instant checkedAt,boolean withdrawn,JsonNode evidence,String fetchState) { }
    public Published read(UUID id) {
        var rows=jdbc.queryForList("""
            select p.snapshot_id,p.checked_at,p.withdrawn,s.payload::text,j.state
            from platform.package_identities i left join platform.package_publications p on p.package_id=i.id
            left join platform.package_evidence_snapshots s on s.id=p.snapshot_id
            left join platform.package_fetch_jobs j on j.package_id=i.id where i.id=?
            """,id);
        if(rows.isEmpty()) return null;var row=rows.get(0);
        return new Published((UUID)row.get("snapshot_id"),row.get("checked_at")==null?null:((java.sql.Timestamp)row.get("checked_at")).toInstant(),
                Boolean.TRUE.equals(row.get("withdrawn")),parse((String)row.get("payload")),(String)row.get("state"));
    }
    public List<Map<String,Object>> catalogue(UUID after) {
        return jdbc.queryForList("""
            select i.id,i.system,i.name,i.version,p.snapshot_id,p.published_at,p.checked_at,p.withdrawn,j.state
            from platform.package_identities i left join platform.package_publications p on p.package_id=i.id
            left join platform.package_fetch_jobs j on j.package_id=i.id
            where (?::uuid is null or i.id>?::uuid) order by i.id limit 25
            """,after,after);
    }
    public List<Map<String,Object>> history(UUID packageId) {
        return jdbc.queryForList("select id,digest,payload,fetched_at from platform.package_evidence_snapshots where package_id=? order by fetched_at desc,id desc limit 25",packageId)
                .stream().map(row -> {var copy=new LinkedHashMap<>(row);copy.put("payload",parse(row.get("payload").toString()));return (Map<String,Object>)copy;}).toList();
    }
    public Map<String,Object> health() {
        if(!ready()) return Map.of("installed",false,"enabled",false,"jobs",List.of());
        return Map.of("installed",true,"enabled",enabled(),"graphEnabled",graphs(),"jobs",jdbc.queryForList("select state,count(*) as count from platform.package_fetch_jobs group by state"),
                "published",jdbc.queryForObject("select count(*) from platform.package_publications where not withdrawn",Long.class));
    }
    public void settings(boolean enabled,boolean graphs,String actor) {
        tx.executeWithoutResult(status -> {
            jdbc.update("update platform.package_intelligence_settings set enabled=?,graph_enabled=?,updated_at=now(),actor=? where singleton",enabled,graphs,actor);
            jdbc.update("insert into platform.package_intelligence_audit(action,actor,details) values('SETTINGS',?,jsonb_build_object('enabled',?::boolean,'graphEnabled',?::boolean))",actor,enabled,graphs);
        });
    }
    public void withdraw(UUID id,String actor) {
        tx.executeWithoutResult(status -> {
            if(!Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from platform.package_publications where package_id=?)",Boolean.class,id)))
                throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND,"Published package evidence not found");
            jdbc.update("update platform.package_publications set withdrawn=true where package_id=?",id);
            jdbc.update("insert into platform.package_intelligence_audit(action,actor,package_id) values('WITHDRAW',?,?)",actor,id);
            jdbc.update("insert into platform.package_publication_outbox(package_id,kind) values(?,'WITHDRAW')",id);
            jdbc.update("update platform.package_fetch_jobs set state='FAILED',lease_id=null,lease_until=null,error_code='WITHDRAWN',updated_at=now() where package_id=?",id);
        });
    }
    private JsonNode parse(String json) { try {return json==null?mapper.createObjectNode():mapper.readTree(json);} catch(Exception e) { throw new IllegalStateException("Invalid stored package evidence",e); } }
    static String sha256(String value) { try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));}catch(Exception e){throw new IllegalStateException(e);} }
}
