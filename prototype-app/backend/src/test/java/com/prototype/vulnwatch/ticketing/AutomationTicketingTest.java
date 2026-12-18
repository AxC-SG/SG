package com.prototype.vulnwatch.ticketing;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

class AutomationTicketingTest {
 @Test void explicitServiceNowUsesTenantRoutingEvenWhenJiraIsConfigured(){
  Tenant tenant=new Tenant();tenant.setId(UUID.randomUUID());
  Finding finding=mock(Finding.class);UUID id=UUID.randomUUID();when(finding.getTenant()).thenReturn(tenant);when(finding.getStatus()).thenReturn(FindingStatus.OPEN);
  FindingRepository repo=mock(FindingRepository.class);when(repo.findById(id)).thenReturn(Optional.of(finding));
  TicketingProvider snow=mock(TicketingProvider.class),jira=mock(TicketingProvider.class);
  when(snow.system()).thenReturn(TicketingSystem.SERVICENOW);when(jira.system()).thenReturn(TicketingSystem.JIRA);when(snow.isConfigured(tenant)).thenReturn(true);when(jira.isConfigured(tenant)).thenReturn(true);
  when(snow.createOrRecoverForFinding(eq(tenant),eq(finding),any(),anyString(),eq(false))).thenReturn(new TicketRef(TicketingSystem.SERVICENOW,"INC1","remote",null,"New","created"));
  TicketingService service=new TicketingService(new TicketingProviderRegistry(List.of(jira,snow)),repo);
  TicketRoutingService routing=mock(TicketRoutingService.class);
  var target=new TicketRoutingService.Target(id,null,null,"UNOWNED",null,null,null,null);
  var batch=new TicketRoutingService.Batch("UNOWNED",null,null,"Tenant ServiceNow Team",RoutingSource.TENANT_DEFAULT,List.of(id));
  var plan=new TicketRoutingService.Plan(new TicketRoutingService.Preview(List.of(batch),List.of(),List.of(),"Tenant ServiceNow Team","hash",null),Map.of(id,target));
  when(routing.plan(eq(tenant),eq(List.of(id)),any(),eq(TicketingSystem.SERVICENOW),eq(false))).thenReturn(plan);
  var tx=mock(org.springframework.transaction.PlatformTransactionManager.class);when(tx.getTransaction(any())).thenReturn(mock(org.springframework.transaction.TransactionStatus.class));service.configure(routing,mock(org.springframework.jdbc.core.JdbcTemplate.class),tx);
  assertEquals("INC1",service.createAutomationTicket(tenant,id,TicketingSystem.SERVICENOW,false,false).externalKey());
  verify(snow).createOrRecoverForFinding(eq(tenant),eq(finding),argThat(r->"Tenant ServiceNow Team".equals(r.routedAssignmentGroup())),eq("scout:"+tenant.getId()+":"+id),eq(false));
  verify(jira,never()).createForFinding(any(),any(),any());verify(repo).saveAndFlush(finding);
  when(finding.getIncidentId()).thenReturn("INC1");when(finding.getIncidentProvider()).thenReturn("servicenow");
  when(routing.plan(eq(tenant),eq(List.of(id)),any(),eq(TicketingSystem.SERVICENOW),eq(true))).thenReturn(plan);
  when(snow.pushFindingStatus(eq(tenant),eq("INC1"),any())).thenReturn(true);
  assertEquals("INC1",service.createAutomationTicket(tenant,id,TicketingSystem.SERVICENOW,true,true).externalKey());
  verify(snow).pushFindingStatus(eq(tenant),eq("INC1"),any());
  verify(snow,times(1)).createOrRecoverForFinding(any(),any(),any(),anyString(),anyBoolean());
 }
 @Test void foreignTenantFindingIsRejectedBeforeProviderCalls(){
  Tenant tenant=new Tenant();tenant.setId(UUID.randomUUID());Tenant foreign=new Tenant();foreign.setId(UUID.randomUUID());
  Finding f=mock(Finding.class);when(f.getTenant()).thenReturn(foreign);UUID id=UUID.randomUUID();FindingRepository repo=mock(FindingRepository.class);when(repo.findById(id)).thenReturn(Optional.of(f));
  var service=new TicketingService(new TicketingProviderRegistry(List.of()),repo);
  assertThrows(TicketingService.AutomationPreflightFailure.class,()->service.createAutomationTicket(tenant,id,TicketingSystem.SERVICENOW,false,false));verify(repo,never()).saveAndFlush(any());
 }
 @Test void credentialDecryptionFailureIsPreflightAndNeverSends(){
  Tenant tenant=new Tenant();tenant.setId(UUID.randomUUID());UUID id=UUID.randomUUID();
  Finding f=mock(Finding.class);when(f.getTenant()).thenReturn(tenant);when(f.getStatus()).thenReturn(FindingStatus.OPEN);
  FindingRepository repo=mock(FindingRepository.class);when(repo.findById(id)).thenReturn(Optional.of(f));
  TicketingProvider snow=mock(TicketingProvider.class);when(snow.system()).thenReturn(TicketingSystem.SERVICENOW);
  when(snow.isConfigured(tenant)).thenThrow(new com.prototype.vulnwatch.service.CredentialEncryptionService.CredentialDecryptionException("Test credential unavailable"));
  var service=new TicketingService(new TicketingProviderRegistry(List.of(snow)),repo);
  assertEquals("SERVICENOW_CREDENTIALS_UNAVAILABLE",assertThrows(TicketingService.AutomationPreflightFailure.class,()->service.createAutomationTicket(tenant,id,TicketingSystem.SERVICENOW,false,false)).getMessage());
  verify(snow,never()).createOrRecoverForFinding(any(),any(),any(),anyString(),anyBoolean());
 }

 @Test void explicitJiraTargetUsesJiraRoutingAndNeverServiceNow(){
  Tenant tenant=new Tenant();tenant.setId(UUID.randomUUID());
  Finding finding=mock(Finding.class);UUID id=UUID.randomUUID();when(finding.getTenant()).thenReturn(tenant);when(finding.getStatus()).thenReturn(FindingStatus.OPEN);
  FindingRepository repo=mock(FindingRepository.class);when(repo.findById(id)).thenReturn(Optional.of(finding));
  TicketingProvider snow=mock(TicketingProvider.class),jira=mock(TicketingProvider.class);
  when(snow.system()).thenReturn(TicketingSystem.SERVICENOW);when(jira.system()).thenReturn(TicketingSystem.JIRA);when(snow.isConfigured(tenant)).thenReturn(true);when(jira.isConfigured(tenant)).thenReturn(true);
  when(jira.createOrRecoverForFinding(eq(tenant),eq(finding),any(),anyString(),eq(false))).thenReturn(new TicketRef(TicketingSystem.JIRA,"SEC-1","1",null,"Open","created"));
  TicketingService service=new TicketingService(new TicketingProviderRegistry(List.of(jira,snow)),repo);
  TicketRoutingService routing=mock(TicketRoutingService.class);
  var batch=new TicketRoutingService.Batch("UNOWNED",null,null,"Jira default",RoutingSource.TENANT_DEFAULT,List.of(id));
  var plan=new TicketRoutingService.Plan(new TicketRoutingService.Preview(List.of(batch),List.of(),List.of(),"Jira default","hash",null),Map.of(id,new TicketRoutingService.Target(id,null,null,"UNOWNED",null,null,null,null)));
  when(routing.plan(eq(tenant),eq(List.of(id)),any(),eq(TicketingSystem.JIRA),eq(false))).thenReturn(plan);
  var tx=mock(org.springframework.transaction.PlatformTransactionManager.class);when(tx.getTransaction(any())).thenReturn(mock(org.springframework.transaction.TransactionStatus.class));service.configure(routing,mock(org.springframework.jdbc.core.JdbcTemplate.class),tx);
  assertEquals("SEC-1",service.createAutomationTicket(tenant,id,TicketingSystem.JIRA,false,false).externalKey());
  verify(snow,never()).createOrRecoverForFinding(any(),any(),any(),anyString(),anyBoolean());
 }
 @Test void unconfiguredTargetFailsBeforeAnySend(){
  Tenant tenant=new Tenant();tenant.setId(UUID.randomUUID());UUID id=UUID.randomUUID();
  Finding f=mock(Finding.class);when(f.getTenant()).thenReturn(tenant);when(f.getStatus()).thenReturn(FindingStatus.OPEN);
  FindingRepository repo=mock(FindingRepository.class);when(repo.findById(id)).thenReturn(Optional.of(f));
  TicketingProvider snow=mock(TicketingProvider.class);when(snow.system()).thenReturn(TicketingSystem.SERVICENOW);when(snow.isConfigured(tenant)).thenReturn(true);
  var service=new TicketingService(new TicketingProviderRegistry(List.of(snow)),repo);
  assertEquals("JIRA_NOT_CONFIGURED",assertThrows(TicketingService.AutomationPreflightFailure.class,()->service.createAutomationTicket(tenant,id,TicketingSystem.JIRA,false,false)).getMessage());
  verify(snow,never()).createOrRecoverForFinding(any(),any(),any(),anyString(),anyBoolean());
 }
}
