package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.FindingRepository;
import org.junit.jupiter.api.*;
import org.springframework.jdbc.core.JdbcTemplate;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

class FindingCreationServiceTest {
 FindingRepository findings=mock(FindingRepository.class);JdbcTemplate jdbc=mock(JdbcTemplate.class);
 FindingCreationService service=new FindingCreationService(findings,jdbc);Tenant tenant=new Tenant();
 FindingIdentity identity;
 @BeforeEach void setup(){tenant.setId(UUID.randomUUID());identity=FindingIdentity.posture(tenant.getId(),"RULE","ARTIFACT",UUID.randomUUID());lenient().when(jdbc.queryForObject(anyString(),eq(Boolean.class),any(),any())).thenReturn(true);lenient().when(findings.saveAndFlush(any())).thenAnswer(c->c.getArgument(0));}
 @AfterEach void cleanup(){TenantContext.clear();}
 Finding candidate(){Finding f=new Finding();f.setTenant(tenant);f.setFindingKind("AI_POSTURE");f.setPolicyId("RULE");f.setStatus(FindingStatus.OPEN);return f;}
 @Test void createsOnceAndDoesNotApplyFactoryDefaultsToAnExistingWorkflow(){
  Finding f=candidate();f.setFingerprint(identity.fingerprint());f.setDueAt(Instant.parse("2027-01-01T00:00:00Z"));f.setDueAtManual(true);f.setSuppressionReason("approved exception");
  when(findings.findByTenant_IdAndFingerprint(tenant.getId(),identity.fingerprint())).thenReturn(Optional.empty(),Optional.of(f));
  var factories=new AtomicInteger();
  var first=service.upsert(tenant,identity,()->{factories.incrementAndGet();return f;},x->FindingCreationService.UpsertAction.UPDATED);
  var second=service.upsert(tenant,identity,()->{factories.incrementAndGet();return candidate();},x->FindingCreationService.UpsertAction.UNCHANGED);
  assertEquals(FindingCreationService.UpsertAction.CREATED,first.action());assertSame(first.finding(),second.finding());assertEquals(1,factories.get());
  assertEquals(Instant.parse("2027-01-01T00:00:00Z"),f.getDueAt());assertTrue(f.isDueAtManual());assertEquals("approved exception",f.getSuppressionReason());verify(findings,times(1)).saveAndFlush(any());
 }
 @Test void reportsReopeningFromTheExistingWorkflowTransition(){
  Finding f=candidate();f.setStatus(FindingStatus.RESOLVED);when(findings.findByTenant_IdAndFingerprint(tenant.getId(),identity.fingerprint())).thenReturn(Optional.of(f));
  var result=service.upsert(tenant,identity,this::candidate,x->{x.setStatus(FindingStatus.OPEN);return FindingCreationService.UpsertAction.UPDATED;});
  assertEquals(FindingCreationService.UpsertAction.REOPENED,result.action());
 }
 @Test void rejectsAnIdentityForAnotherTenantBeforeAnyDatabaseAccess(){
  var foreign=FindingIdentity.posture(UUID.randomUUID(),"RULE","ARTIFACT",identity.subjectId());
  assertThrows(IllegalArgumentException.class,()->service.upsert(tenant,foreign,this::candidate,x->FindingCreationService.UpsertAction.UPDATED));verifyNoInteractions(findings,jdbc);
 }
 @Test void rejectsCrossTenantThreadContext(){
  TenantContext.setCurrentTenantId(UUID.randomUUID());assertThrows(IllegalStateException.class,()->service.find(tenant,identity));verifyNoInteractions(findings,jdbc);
 }
 @Test void rejectsSubjectsOutsideTheTenant(){
  when(jdbc.queryForObject(anyString(),eq(Boolean.class),any(),any())).thenReturn(false);
  assertThrows(IllegalArgumentException.class,()->service.upsert(tenant,identity,this::candidate,x->FindingCreationService.UpsertAction.UPDATED));verifyNoInteractions(findings);
 }
 @Test void rejectsForeignTenantOrDifferentKindRecordsReturnedFromStorage(){
  Finding f=candidate();f.setTenant(new Tenant());when(findings.findByTenant_IdAndFingerprint(tenant.getId(),identity.fingerprint())).thenReturn(Optional.of(f));
  assertThrows(IllegalArgumentException.class,()->service.find(tenant,identity));f.setTenant(tenant);f.setFindingKind("CRYPTO");assertThrows(IllegalArgumentException.class,()->service.find(tenant,identity));
 }
 @Test void identityRulesKeepTenantsKindsSubjectsAndPoliciesSeparate(){
  UUID id=UUID.randomUUID();
  assertNotEquals(FindingIdentity.posture(tenant.getId(),"RULE","ARTIFACT",id).fingerprint(),FindingIdentity.exposure(tenant.getId(),"RULE",id).fingerprint());
  assertNotEquals(FindingIdentity.posture(tenant.getId(),"RULE","ARTIFACT",id),FindingIdentity.posture(tenant.getId(),"OTHER","ARTIFACT",id));
  assertNotEquals(FindingIdentity.exposure(tenant.getId(),"RULE",id),FindingIdentity.exposure(UUID.randomUUID(),"RULE",id));
  assertEquals(FindingIdentity.application(tenant.getId(),id,"pkg:npm/glob"),FindingIdentity.application(tenant.getId(),id,"pkg:npm/glob"));
  assertNotEquals(FindingIdentity.application(tenant.getId(),id,"pkg:npm/glob"),FindingIdentity.application(tenant.getId(),UUID.randomUUID(),"pkg:npm/glob"));
 }
}
