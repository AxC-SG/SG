package com.prototype.vulnwatch.automation;

import com.prototype.vulnwatch.ticketing.TicketingProviderRegistry;
import com.prototype.vulnwatch.ticketing.TicketingSystem;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.*;
import java.util.*;
import java.util.function.Supplier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import static com.prototype.vulnwatch.automation.FindingAutomationPolicy.Trigger;

@Service
public class FindingAutomationStore {
    final JdbcTemplate jdbc;
    final ObjectMapper json;
    private final TenantSchemaExecutionService schemas;
    private final PlatformTransactionManager transactions;
    public FindingAutomationStore(JdbcTemplate jdbc,ObjectMapper json,TenantSchemaExecutionService schemas,PlatformTransactionManager transactions) {
        this.jdbc=jdbc;this.json=json;this.schemas=schemas;this.transactions=transactions;
    }
    public <T> T inTenant(Tenant tenant,Supplier<T> work) {
        if(tenant==null || tenant.getId()==null)throw new IllegalArgumentException("Tenant is required");
        UUID current=TenantContext.getCurrentTenantId();
        if(current!=null && !current.equals(tenant.getId()))throw new IllegalStateException("Automation cannot switch tenants");
        return schemas.run(tenant,()->new TransactionTemplate(transactions).execute(status->work.get()));
    }
    /** The active SBOM sources whose current document supports this component; empty when none does. */
    Set<UUID> sbomSources(Tenant tenant,UUID component) {
        return new HashSet<>(jdbc.queryForList("""
            select distinct s.id from bom_component_contributions c join bom_sources s on s.id=c.source_id and s.tenant_id=c.tenant_id
            where c.tenant_id=? and c.inventory_component_id=? and c.contribution_state='SUPPORTED' and s.bom_type='SBOM' and s.state='ACTIVE'
            """,UUID.class,tenant.getId(),component));
    }
    public void triggered(UUID tenantId,Trigger trigger) {
        Tenant tenant=new Tenant();tenant.setId(tenantId);triggered(tenant,trigger);
    }
    public List<Map<String,Object>> response(List<Map<String,Object>> rows) {
        for(var row:rows)for(String key:List.of("config","snapshot","investigation"))if(row.get(key)!=null) {
            // Policies are returned as read, so one saved under the ServiceNow flag shows its ServiceNow target.
            try{row.put(key,"investigation".equals(key)?json.readTree(row.get(key).toString()):json.valueToTree(decode(row.get(key))));}catch(Exception error){throw new IllegalStateException("Invalid stored automation data",error);}
        }
        return rows;
    }
    public String encode(Object value) {try{return json.writeValueAsString(value);}catch(Exception e){throw new IllegalArgumentException("Invalid automation policy",e);}}
    public FindingAutomationPolicy decode(Object value) {
        try{
            var node=(com.fasterxml.jackson.databind.node.ObjectNode)json.readTree(value.toString());
            // Policies saved before the ticket target choice stored a ServiceNow flag; it meant ServiceNow.
            var legacy=node.remove("createServiceNowIncident");
            if(legacy!=null && legacy.asBoolean() && !node.hasNonNull("ticketTarget"))node.put("ticketTarget",TicketingSystem.SERVICENOW.name());
            return json.treeToValue(node,FindingAutomationPolicy.class);
        }catch(Exception e){throw new IllegalArgumentException("Invalid automation policy",e);}
    }
    private TicketingProviderRegistry ticketing;
    @org.springframework.beans.factory.annotation.Autowired(required=false)
    void setTicketing(TicketingProviderRegistry ticketing){this.ticketing=ticketing;}
    /** A ticket target must be a system this tenant has configured. */
    void validateTicketTarget(Tenant tenant,FindingAutomationPolicy policy) {
        if(!policy.createsTickets())return;
        if(ticketing==null || !ticketing.configuredSystems(tenant).contains(policy.ticketTarget()))
            throw new IllegalArgumentException("Configure "+policy.ticketTarget().displayName()+" before choosing it for automation tickets");
    }
    public List<Map<String,Object>> list(Tenant tenant) {return inTenant(tenant,()->jdbc.queryForList("select id,name,enabled,revision,config,next_run_at,updated_at from finding_automation_policies where tenant_id=? and deleted_at is null order by created_at,id",tenant.getId()));}
    public Map<String,Object> policy(Tenant tenant,UUID id) {
        var rows=jdbc.queryForList("select * from finding_automation_policies where tenant_id=? and id=? and deleted_at is null",tenant.getId(),id);
        if(rows.isEmpty())throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Automation policy not found");return rows.get(0);
    }
    public void validateScope(Tenant tenant,FindingAutomationPolicy policy) {
        for(UUID id:policy.applicationIds())owned(tenant,"select exists(select 1 from assets where tenant_id=? and id=? and type='APPLICATION' and state='ACTIVE')",id);
        for(UUID id:policy.assetIds())owned(tenant,"select exists(select 1 from assets where tenant_id=? and id=? and type<>'APPLICATION' and state='ACTIVE')",id);
        for(UUID id:policy.softwareIdentityIds())owned(tenant,"select exists(select 1 from inventory_components where tenant_id=? and software_identity_id=? and component_status='ACTIVE')",id);
        for(UUID id:policy.bomSourceIds())owned(tenant,"select exists(select 1 from bom_sources b join assets a on a.id=b.asset_id and a.tenant_id=b.tenant_id where b.tenant_id=? and b.id=? and b.bom_type='SBOM' and b.state='ACTIVE' and a.type='APPLICATION' and a.state='ACTIVE')",id);
    }
    private void owned(Tenant tenant,String query,UUID id) {
        if(!Boolean.TRUE.equals(jdbc.queryForObject(query,Boolean.class,tenant.getId(),id)))throw new IllegalArgumentException("Selected scope is outside this tenant or inactive");
    }
    public Map<String,Object> options(Tenant tenant) {return inTenant(tenant,()->Map.of(
        "assets",jdbc.queryForList("select id,name,type from assets where tenant_id=? and type<>'APPLICATION' and state='ACTIVE' order by name,id",tenant.getId()),
        "applications",jdbc.queryForList("select id,name from assets where tenant_id=? and type='APPLICATION' and state='ACTIVE' order by name,id",tenant.getId()),
        "software",jdbc.queryForList("select distinct s.id,s.display_name as name,s.vendor from platform.software_identities s join inventory_components c on c.software_identity_id=s.id where c.tenant_id=? and c.component_status='ACTIVE' order by name,s.id",tenant.getId()),
        "bomSources",jdbc.queryForList("select s.id,s.asset_id,a.name as asset_name,s.source_reference,s.supplier from bom_sources s join assets a on a.id=s.asset_id and a.tenant_id=s.tenant_id where s.tenant_id=? and s.bom_type='SBOM' and s.state='ACTIVE' and a.state='ACTIVE' and a.type='APPLICATION' order by a.name,s.id",tenant.getId())
    ));}
    /**
     * Whether an enabled finding-creating policy owns creation for this component, so correlation leaves new findings
     * to the policy worker. A tenant with no such policy keeps automatic creation. The scope test is the one
     * {@link FindingAutomationCandidates} applies.
     */
    public boolean controlled(com.prototype.vulnwatch.domain.Tenant tenant,com.prototype.vulnwatch.domain.InventoryComponent component) {
        var asset=component.getAsset();
        if(asset==null)return false;
        var policies=jdbc.queryForList("select config from finding_automation_policies where tenant_id=? and enabled and deleted_at is null",String.class,tenant.getId())
            .stream().map(this::decode).filter(FindingAutomationPolicy::createsFindings).toList();
        if(policies.isEmpty())return false;
        boolean application=asset.getType()==com.prototype.vulnwatch.domain.AssetType.APPLICATION;
        Set<UUID> sources=application?sbomSources(tenant,component.getId()):Set.of();
        UUID identity=component.getSoftwareIdentity()==null?null:component.getSoftwareIdentity().getId();
        return policies.stream().anyMatch(p->{
            boolean inScope=application
                ? p.scopes().contains(FindingAutomationPolicy.Scope.SBOM_APPLICATIONS) && !sources.isEmpty()
                    && (p.applicationIds().isEmpty() || p.applicationIds().contains(asset.getId()))
                    && (p.bomSourceIds().isEmpty() || p.bomSourceIds().stream().anyMatch(sources::contains))
                : p.scopes().contains(FindingAutomationPolicy.Scope.SOFTWARE_ASSETS)
                    && (p.assetIds().isEmpty() || p.assetIds().contains(asset.getId()));
            return inScope && (p.packageNames().isEmpty() || p.packageNames().contains(component.getPackageName()))
                && (p.softwareIdentityIds().isEmpty() || (identity!=null && p.softwareIdentityIds().contains(identity)));
        });
    }
    public UUID save(Tenant tenant,UUID id,FindingAutomationPolicy config) {return inTenant(tenant,()->{
        validateScope(tenant,config);validateTicketTarget(tenant,config);UUID key=id==null?UUID.randomUUID():id;
        if(id==null)jdbc.update("insert into finding_automation_policies(id,tenant_id,name,enabled,config,next_run_at) values(?,?,?,?,?::jsonb,case when ?::integer is null then null else now()+(? * interval '1 hour') end)",key,tenant.getId(),config.name(),config.enabled(),encode(config),config.scheduleHours(),config.scheduleHours());
        else {
            policy(tenant,id);
            jdbc.update("update finding_automation_policies set name=?,enabled=?,revision=revision+1,config=?::jsonb,next_run_at=case when ?::integer is null then null else now()+(? * interval '1 hour') end,updated_at=now() where tenant_id=? and id=?",config.name(),config.enabled(),encode(config),config.scheduleHours(),config.scheduleHours(),tenant.getId(),id);
            jdbc.update("update finding_automation_runs set status='CANCELLED',completed_at=now(),error_code='POLICY_CHANGED' where tenant_id=? and policy_id=? and status='QUEUED'",tenant.getId(),id);
        }
        return key;
    });}
    public void delete(Tenant tenant,UUID id) {inTenant(tenant,()->{policy(tenant,id);jdbc.update("update finding_automation_policies set deleted_at=now(),enabled=false,revision=revision+1 where tenant_id=? and id=?",tenant.getId(),id);jdbc.update("update finding_automation_runs set status='CANCELLED',completed_at=now(),error_code='POLICY_DELETED' where tenant_id=? and policy_id=? and status='QUEUED'",tenant.getId(),id);return null;});}
    public UUID enqueue(Tenant tenant,UUID policyId,Trigger trigger,UUID requestKey) {return inTenant(tenant,()->{
        jdbc.queryForList("select id from finding_automation_policies where tenant_id=? and id=? for update",tenant.getId(),policyId);
        var p=policy(tenant,policyId);var config=decode(p.get("config"));
        if(!Boolean.TRUE.equals(p.get("enabled")))throw new IllegalArgumentException("Policy is disabled");
        if(!config.triggers().contains(trigger))throw new IllegalArgumentException("Trigger is not enabled for this policy");
        // Serialize queue coalescing with edits and other requests; an event arriving during RUNNING queues a successor.
        jdbc.queryForObject("select id from finding_automation_policies where tenant_id=? and id=? for update",UUID.class,tenant.getId(),policyId);
        if(requestKey!=null){var prior=jdbc.queryForList("select run_id from finding_automation_requests where tenant_id=? and policy_id=? and request_key=?",UUID.class,tenant.getId(),policyId,requestKey);if(!prior.isEmpty())return prior.get(0);}
        var pending=jdbc.queryForList("select id from finding_automation_runs where tenant_id=? and policy_id=? and status='QUEUED'",UUID.class,tenant.getId(),policyId);
        if(!pending.isEmpty()) {
            if(requestKey!=null)jdbc.update("insert into finding_automation_requests(tenant_id,policy_id,request_key,run_id) values(?,?,?,?)",tenant.getId(),policyId,requestKey,pending.get(0));
            return pending.get(0);
        }
        UUID id=UUID.randomUUID();jdbc.update("insert into finding_automation_runs(id,tenant_id,policy_id,policy_revision,snapshot,trigger,request_key) values(?,?,?,?,?::jsonb,?,?)",id,tenant.getId(),policyId,p.get("revision"),encode(config),trigger.name(),requestKey);
        if(requestKey!=null)jdbc.update("insert into finding_automation_requests(tenant_id,policy_id,request_key,run_id) values(?,?,?,?)",tenant.getId(),policyId,requestKey,id);
        return id;
    });}
    public void triggered(Tenant tenant,Trigger trigger) {
        inTenant(tenant,()->{for(var p:jdbc.queryForList("select id,config from finding_automation_policies where tenant_id=? and enabled and deleted_at is null",tenant.getId()))
            if(decode(p.get("config")).triggers().contains(trigger)
                && (trigger!=Trigger.SBOM_EVALUATED || decode(p.get("config")).scopes().contains(FindingAutomationPolicy.Scope.SBOM_APPLICATIONS))
                && (trigger!=Trigger.INVENTORY_EVALUATED || decode(p.get("config")).scopes().contains(FindingAutomationPolicy.Scope.SOFTWARE_ASSETS)))enqueue(tenant,(UUID)p.get("id"),trigger,null);return null;});
    }
    public void schedule(Tenant tenant) {inTenant(tenant,()->{
        for(var p:jdbc.queryForList("select id from finding_automation_policies where tenant_id=? and enabled and deleted_at is null and next_run_at<=now() for update skip locked",tenant.getId())) {
            UUID id=(UUID)p.get("id");var config=decode(policy(tenant,id).get("config"));enqueue(tenant,id,Trigger.SCHEDULE,null);
            jdbc.update("update finding_automation_policies set next_run_at=now()+(? * interval '1 hour') where tenant_id=? and id=?",config.scheduleHours(),tenant.getId(),id);
        }return null;
    });}
    public void retry(Tenant tenant,UUID id) {inTenant(tenant,()->{
        var rows=jdbc.queryForList("select policy_id,policy_revision from finding_automation_runs where tenant_id=? and id=? and status='FAILED' for update",tenant.getId(),id);
        if(rows.isEmpty())throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Failed run not found");
        var p=policy(tenant,(UUID)rows.get(0).get("policy_id"));
        if(!Boolean.TRUE.equals(p.get("enabled")) || !p.get("revision").equals(rows.get(0).get("policy_revision")))throw new IllegalArgumentException("Run policy has changed; execute the current policy instead");
        jdbc.update("update finding_automation_runs set status='RUNNING',attempts=0,claim_token=null,lease_until=now(),next_attempt_at=now(),completed_at=null,error_code=null where tenant_id=? and id=?",tenant.getId(),id);return null;
    });}
    public List<Map<String,Object>> runs(Tenant tenant) {return inTenant(tenant,()->jdbc.queryForList("""
        select r.id,r.policy_id,p.name as policy_name,r.policy_revision,r.snapshot,r.trigger,r.status,r.attempts,r.error_code,r.created_at,r.started_at,r.completed_at,
        count(i.id) as total,count(i.id) filter(where i.status<>'PENDING') as processed,
        count(i.id) filter(where i.action='CREATED') as created,count(i.id) filter(where i.action='UPDATED') as updated,
        count(i.id) filter(where i.action='REOPENED') as reopened,count(i.id) filter(where i.action='UNCHANGED') as unchanged,
        count(i.id) filter(where i.status='SKIPPED') as skipped,coalesce(sum(i.investigated),0) as investigated
        from finding_automation_runs r join finding_automation_policies p on p.id=r.policy_id and p.tenant_id=r.tenant_id
        left join finding_automation_items i on i.run_id=r.id and i.tenant_id=r.tenant_id where r.tenant_id=?
        group by r.id,p.name order by r.created_at desc,r.id limit 100
        """,tenant.getId()));}
    public List<Map<String,Object>> items(Tenant tenant,UUID run) {return inTenant(tenant,()->{
        if(!Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from finding_automation_runs where tenant_id=? and id=?)",Boolean.class,tenant.getId(),run)))throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Automation run not found");
        return jdbc.queryForList("select i.*,d.id as incident_delivery_id,d.status as incident_status,d.external_key as incident_key,d.error_code as incident_error,a.name as asset_name from finding_automation_items i left join finding_automation_incidents d on d.item_id=i.id and d.tenant_id=i.tenant_id join assets a on a.id=i.asset_id and a.tenant_id=i.tenant_id where i.tenant_id=? and i.run_id=? order by a.name,i.package_identity limit 1000",tenant.getId(),run);
    });}
    public void retryIncident(Tenant tenant,UUID id){inTenant(tenant,()->{if(jdbc.update("update finding_automation_incidents set status=case when reconcile_only then 'UNCERTAIN' else 'QUEUED' end,attempts=0,next_attempt_at=now(),error_code=null where tenant_id=? and id=? and status in ('FAILED','UNCERTAIN')",tenant.getId(),id)!=1)throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Retryable incident delivery not found");return null;});}

}
