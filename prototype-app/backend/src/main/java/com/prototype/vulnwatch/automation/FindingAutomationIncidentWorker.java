package com.prototype.vulnwatch.automation;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.*;
import com.prototype.vulnwatch.ticketing.TicketingService;
import com.prototype.vulnwatch.service.ServiceNowIncidentService;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.scheduling.annotation.Scheduled;

/** Delivery is committed separately from finding creation. Expired sends only reconcile. */
@Service
public class FindingAutomationIncidentWorker {
 private final FindingAutomationStore store;
 private final TicketingService tickets;
 private final TenantService tenants;
 private final TenantSchemaExecutionService schemas;
 private final BackgroundTaskExecutionPolicy background;
 public FindingAutomationIncidentWorker(FindingAutomationStore store,TicketingService tickets,TenantService tenants,TenantSchemaExecutionService schemas,BackgroundTaskExecutionPolicy background){this.store=store;this.tickets=tickets;this.tenants=tenants;this.schemas=schemas;this.background=background;}
 @Scheduled(fixedDelayString="${app.finding-automation.incident-poll-ms:5000}")
 public void poll(){if(!background.allowsBackgroundTask("finding-automation-incidents"))return;
  for(Tenant tenant:TenantContext.runAsPlatform(tenants::listActiveTenants))try{processOne(tenant);}catch(RuntimeException e){org.slf4j.LoggerFactory.getLogger(getClass()).warn("Incident delivery tenant={} category={}",tenant.getId(),e.getClass().getSimpleName());}}
 public boolean processOne(Tenant tenant){
  var row=store.inTenant(tenant,()->{
   store.jdbc.update("update finding_automation_incidents d set status='SKIPPED',error_code='POLICY_DISABLED',updated_at=now() from finding_automation_runs r join finding_automation_policies p on p.id=r.policy_id and p.tenant_id=r.tenant_id where d.tenant_id=? and r.tenant_id=d.tenant_id and r.id=d.run_id and d.status='QUEUED' and not d.reconcile_only and (not p.enabled or p.deleted_at is not null)",tenant.getId());
   store.jdbc.update("update finding_automation_incidents set status='UNCERTAIN',error_code='SERVICENOW_OUTCOME_UNCONFIRMED',claim_token=null,lease_until=null,updated_at=now() where tenant_id=? and status='SENDING' and lease_until<now() and attempts>=3",tenant.getId());
   var rows=store.jdbc.queryForList("select * from finding_automation_incidents where tenant_id=? and attempts<3 and next_attempt_at<=now() and (status in ('QUEUED','UNCERTAIN') or (status='SENDING' and lease_until<now())) order by created_at,id limit 1 for update skip locked",tenant.getId());
   if(rows.isEmpty())return null;
   var r=rows.get(0);boolean recovery=Boolean.TRUE.equals(r.get("reconcile_only"))||"SENDING".equals(r.get("status"));UUID token=UUID.randomUUID();
   store.jdbc.update("update finding_automation_incidents set status='SENDING',reconcile_only=true,claim_token=?,lease_until=now()+interval '10 minutes',attempts=attempts+1,updated_at=now() where tenant_id=? and id=?",token,tenant.getId(),r.get("id"));r.put("token",token);r.put("recovery",recovery);return r;
  });
  if(row==null)return false;
  String status="SUCCEEDED",code=null,key=null;boolean recovery=Boolean.TRUE.equals(row.get("recovery"));
  try{var ref=schemas.run(tenant,()->tickets.createServiceNowAutomationTicket(tenant,(UUID)row.get("finding_id"),"REOPENED".equals(row.get("action")),Boolean.TRUE.equals(row.get("recovery"))));key=ref.externalKey();}
  catch(TicketingService.AutomationPreflightFailure e){status="FAILED";code=e.getMessage();}
  catch(ServiceNowIncidentService.IncidentBeforeSendFailure e){status="FAILED";code=e.getMessage();}
  catch(RuntimeException e){status="UNCERTAIN";code="SERVICENOW_OUTCOME_UNCONFIRMED";recovery=true;}
  String result=status,error=code,external=key;boolean reconcile=recovery;
  store.inTenant(tenant,()->{store.jdbc.update("update finding_automation_incidents set status=?,error_code=?,external_key=?,reconcile_only=?,claim_token=null,lease_until=null,next_attempt_at=now()+interval '60 seconds',updated_at=now() where tenant_id=? and id=? and claim_token=?",result,error,external,reconcile,tenant.getId(),row.get("id"),row.get("token"));return null;});return true;
 }
}
