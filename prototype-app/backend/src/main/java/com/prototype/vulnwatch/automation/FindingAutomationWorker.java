package com.prototype.vulnwatch.automation;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.*;
import java.util.*;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.slf4j.LoggerFactory;

@Service
public class FindingAutomationWorker {
    private final FindingAutomationStore store;
    private final FindingAutomationExecutor executor;
    private final TenantService tenants;
    private final TenantSchemaExecutionService schemas;
    private final BackgroundTaskExecutionPolicy background;
    public FindingAutomationWorker(FindingAutomationStore store,FindingAutomationExecutor executor,TenantService tenants,TenantSchemaExecutionService schemas,BackgroundTaskExecutionPolicy background) {
        this.store=store;this.executor=executor;this.tenants=tenants;this.schemas=schemas;this.background=background;
    }
    @Scheduled(fixedDelayString="${app.finding-automation.poll-ms:3000}")
    public void poll() {
        if(!background.allowsBackgroundTask("finding-automation"))return;
        for(Tenant tenant:TenantContext.runAsPlatform(tenants::listActiveTenants)) {
            if(!background.allowsBackgroundTask("finding-automation-tenant"))break;
            try{store.schedule(tenant);processOne(tenant);}catch(RuntimeException e){LoggerFactory.getLogger(getClass()).warn("Finding automation tenant={} category={}",tenant.getId(),e.getClass().getSimpleName());}
        }
    }
    public boolean processOne(Tenant tenant) {
        Map<String,Object> run=claim(tenant);if(run==null)return false;
        UUID id=(UUID)run.get("id"),token=(UUID)run.get("claim_token");
        try {
            var policy=store.decode(run.get("snapshot"));
            if(!Boolean.TRUE.equals(run.get("initialized"))) {
                var groups=executor.preview(tenant,policy);
                store.inTenant(tenant,()->{
                    if(!owned(tenant,id,token))return null;
                    for(var group:groups)store.jdbc.update("insert into finding_automation_items(id,tenant_id,run_id,asset_id,package_identity,inventory_scope) values(?,?,?,?,?,?) on conflict do nothing",UUID.randomUUID(),tenant.getId(),id,group.assetId(),group.packageIdentity(),group.scope().name());
                    store.jdbc.update("update finding_automation_runs set initialized=true where tenant_id=? and id=? and claim_token=?",tenant.getId(),id,token);return null;
                });
            }
            var items=store.inTenant(tenant,()->store.jdbc.queryForList("select * from finding_automation_items where tenant_id=? and run_id=? and status='PENDING' order by id limit 1",tenant.getId(),id));
            if(!items.isEmpty()) {
                var item=items.get(0);List<Map<String,Object>> input=List.of();Map<String,Object> investigation=Map.of();
                if(policy.investigates()) {
                    input=executor.investigationInput(tenant,policy,(UUID)item.get("asset_id"),(String)item.get("package_identity"));
                    var finalInput=input;
                    investigation=schemas.run(tenant,()->executor.investigate(finalInput));
                }
                executor.executeItem(tenant,run,item,token,input,investigation);
            }
            store.inTenant(tenant,()->{
                if(!owned(tenant,id,token))return null;
                boolean pending=Boolean.TRUE.equals(store.jdbc.queryForObject("select exists(select 1 from finding_automation_items where tenant_id=? and run_id=? and status='PENDING')",Boolean.class,tenant.getId(),id));
                store.jdbc.update("update finding_automation_runs set status=?,completed_at=case when ? then null else now() end,claim_token=null,lease_until=now(),error_code=null where tenant_id=? and id=? and claim_token=?",pending?"RUNNING":"SUCCEEDED",pending,tenant.getId(),id,token);return null;
            });
        }catch(RuntimeException error) {
            store.inTenant(tenant,()->{store.jdbc.update("update finding_automation_runs set attempts=attempts+1,status=case when attempts>=2 then 'FAILED' else 'RUNNING' end,error_code=?,claim_token=null,lease_until=now(),next_attempt_at=now()+interval '30 seconds',completed_at=case when attempts>=2 then now() else null end where tenant_id=? and id=? and claim_token=?",error.getClass().getSimpleName(),tenant.getId(),id,token);return null;});
        }
        return true;
    }
    private boolean owned(Tenant tenant,UUID id,UUID token) {
        return !store.jdbc.queryForList("select id from finding_automation_runs where tenant_id=? and id=? and claim_token=? and status='RUNNING' and lease_until>now() for update",tenant.getId(),id,token).isEmpty();
    }
    private Map<String,Object> claim(Tenant tenant) {return store.inTenant(tenant,()->{
        store.jdbc.update("update finding_automation_runs r set status='CANCELLED',completed_at=now(),claim_token=null,error_code='POLICY_CHANGED' from finding_automation_policies p where r.tenant_id=? and p.tenant_id=r.tenant_id and p.id=r.policy_id and r.status in ('QUEUED','RUNNING') and (not p.enabled or p.deleted_at is not null or p.revision<>r.policy_revision)",tenant.getId());
        store.jdbc.update("update finding_automation_runs set status='FAILED',completed_at=now(),error_code='LEASE_EXPIRED' where tenant_id=? and status='RUNNING' and lease_until<now() and claim_token is not null and attempts>=2",tenant.getId());
        var rows=store.jdbc.queryForList("""
            select r.* from finding_automation_runs r join finding_automation_policies p on p.id=r.policy_id and p.tenant_id=r.tenant_id
            where r.tenant_id=? and r.next_attempt_at<=now() and (r.status='QUEUED' or (r.status='RUNNING' and r.lease_until<=now()))
            and p.enabled and p.deleted_at is null and p.revision=r.policy_revision
            and not exists(select 1 from finding_automation_runs busy where busy.tenant_id=r.tenant_id and busy.policy_id=r.policy_id and busy.id<>r.id and busy.status='RUNNING' and busy.lease_until>now())
            order by r.created_at,r.id limit 1 for update of r,p skip locked
            """,tenant.getId());
        if(rows.isEmpty())return null;
        var run=rows.get(0);UUID token=UUID.randomUUID();
        store.jdbc.update("update finding_automation_runs set status='RUNNING',attempts=attempts+case when claim_token is not null then 1 else 0 end,claim_token=?,lease_until=now()+interval '10 minutes',started_at=coalesce(started_at,now()) where tenant_id=? and id=?",token,tenant.getId(),run.get("id"));
        run.put("claim_token",token);return run;
    });}
}
