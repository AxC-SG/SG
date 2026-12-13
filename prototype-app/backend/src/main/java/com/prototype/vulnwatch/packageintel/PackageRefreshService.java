package com.prototype.vulnwatch.packageintel;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/** Snapshot scope membership once, then submit requests in resumable bounded batches. */
@Service
public class PackageRefreshService {
    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final TenantSchemaExecutionService schemas;
    private final TenantPackageIntelligenceService evidence;
    public PackageRefreshService(JdbcTemplate jdbc,TenantSchemaExecutionService schemas,TenantPackageIntelligenceService evidence){
        this.jdbc=jdbc;this.schemas=schemas;this.evidence=evidence;
        tx=new TransactionTemplate(new DataSourceTransactionManager(Objects.requireNonNull(jdbc.getDataSource())));tx.setTimeout(10);
    }
    private boolean ready(){return Boolean.TRUE.equals(jdbc.queryForObject("select to_regclass('package_refresh_jobs') is not null",Boolean.class));}
    public Map<String,Object> enqueue(Tenant tenant,String kind,UUID target,String actor) {return schemas.run(tenant,()->tx.execute(status->{
        if(!ready()) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Package refresh schema is not installed");
        String predicate=switch(kind){
            case "application" -> "ic.asset_id=? and exists(select 1 from assets a where a.id=ic.asset_id and a.tenant_id=ic.tenant_id and a.type='APPLICATION')";
            case "host" -> "ic.asset_id=? and exists(select 1 from assets a where a.id=ic.asset_id and a.tenant_id=ic.tenant_id and a.type='HOST')";
            case "bom" -> "exists(select 1 from bom_component_contributions claim join bom_ingestion_records document on document.id=claim.bom_id and document.status='ACTIVE' where claim.tenant_id=ic.tenant_id and claim.inventory_component_id=ic.id and claim.bom_id=? and claim.contribution_state<>'WITHDRAWN')";
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Unsupported refresh scope");
        };
        var ids=jdbc.queryForList("select ic.id from inventory_components ic where ic.tenant_id=? and ic.component_status='ACTIVE' and "+predicate+" order by ic.id limit 10001",UUID.class,tenant.getId(),target);
        if(ids.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"No active software components in this scope");
        if(ids.size()>10000) throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE,"Select a scope with at most 10000 software components");
        UUID proposed=UUID.randomUUID();
        var inserted=jdbc.queryForList("insert into package_refresh_jobs(id,tenant_id,kind,target_id,actor) values(?,?,?,?,?) on conflict do nothing returning id",UUID.class,proposed,tenant.getId(),kind,target,actor);
        if(inserted.isEmpty()) return job(tenant,jdbc.queryForObject("select id from package_refresh_jobs where tenant_id=? and kind=? and target_id=? and state in ('QUEUED','SUBMITTING')",UUID.class,tenant.getId(),kind,target));
        jdbc.batchUpdate("insert into package_refresh_items(tenant_id,job_id,component_id) values(?,?,?)",ids,100,(statement,id)->{statement.setObject(1,tenant.getId());statement.setObject(2,proposed);statement.setObject(3,id);});
        return job(tenant,proposed);
    }));}
    public Map<String,Object> job(Tenant tenant,UUID id){return schemas.run(tenant,()->{
        var rows=jdbc.queryForList("""
            select j.id,j.state,j.kind,j.target_id,j.created_at,j.updated_at,count(i.component_id) as total,
            count(*) filter(where i.state<>'PENDING') as processed,
            count(*) filter(where i.state='SKIPPED') as skipped,count(*) filter(where i.state='FAILED') as failed
            from package_refresh_jobs j left join package_refresh_items i on i.job_id=j.id and i.tenant_id=j.tenant_id
            where j.tenant_id=? and j.id=? group by j.id
            """,tenant.getId(),id);
        if(rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Refresh job not found");
        var result=new LinkedHashMap<>(rows.get(0));result.put("phase","SUBMITTING_PROVIDER_REQUESTS");
        result.put("message","Submitted requests are separate from provider retrieval and vulnerability evaluation");return result;
    });}
    public void cancel(Tenant tenant,UUID id){schemas.run(tenant,()->{
        job(tenant,id);jdbc.update("update package_refresh_jobs set state='CANCELLED',lease_id=null,lease_until=null,updated_at=now() where tenant_id=? and id=? and state in ('QUEUED','SUBMITTING')",tenant.getId(),id);
    });}
    private record Batch(UUID id,UUID lease) { }
    public void process(Tenant tenant){schemas.run(tenant,()->{
        if(!ready()) return;
        Batch batch=tx.execute(status->{
            var jobs=jdbc.queryForList("select id from package_refresh_jobs where tenant_id=? and (state='QUEUED' or (state='SUBMITTING' and lease_until<now())) order by created_at,id for update skip locked limit 1",UUID.class,tenant.getId());
            if(jobs.isEmpty()) return null;UUID lease=UUID.randomUUID(),id=jobs.get(0);
            jdbc.update("update package_refresh_jobs set state='SUBMITTING',lease_id=?,lease_until=now()+interval '2 minutes',updated_at=now() where tenant_id=? and id=?",lease,tenant.getId(),id);return new Batch(id,lease);
        });
        if(batch==null) return;
        var ids=jdbc.queryForList("select component_id from package_refresh_items where tenant_id=? and job_id=? and state='PENDING' order by component_id limit 25",UUID.class,tenant.getId(),batch.id());
        for(UUID id:ids){
            if(!Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from package_refresh_jobs where tenant_id=? and id=? and state='SUBMITTING' and lease_id=? and lease_until>now())",Boolean.class,tenant.getId(),batch.id(),batch.lease()))) break;
            String state;
            try {state=evidence.component(tenant,id,true).state().equals("UNSUPPORTED")?"SKIPPED":"SUBMITTED";}
            catch(ResponseStatusException e){
                if(e.getStatusCode().value()==429 || e.getStatusCode().value()==503) break;
                state=e.getStatusCode().value()==404?"SKIPPED":"FAILED";
            }
            catch(RuntimeException e){state="FAILED";}
            jdbc.update("update package_refresh_items set state=? where tenant_id=? and job_id=? and component_id=? and exists(select 1 from package_refresh_jobs where id=? and tenant_id=? and state='SUBMITTING' and lease_id=? and lease_until>now())",state,tenant.getId(),batch.id(),id,batch.id(),tenant.getId(),batch.lease());
        }
        jdbc.update("""
            update package_refresh_jobs set state=case when exists(select 1 from package_refresh_items where tenant_id=? and job_id=? and state='PENDING') then 'QUEUED' else 'SUBMITTED' end,
            lease_id=null,lease_until=null,updated_at=now() where tenant_id=? and id=? and state='SUBMITTING' and lease_id=? and lease_until>now()
            """,tenant.getId(),batch.id(),tenant.getId(),batch.id(),batch.lease());
    });}
}
