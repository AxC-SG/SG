package com.prototype.vulnwatch.service;
import com.prototype.vulnwatch.domain.*;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;
import java.util.UUID;
class SoftwareFindingCreationServiceTest {
 @Test void routesHostCandidatesThroughTheSharedCreationLayer(){
  var core=mock(FindingCreationService.class);var adapter=new SoftwareFindingCreationService(core);
  Tenant tenant=new Tenant();tenant.setId(UUID.randomUUID());Asset asset=new Asset();asset.setType(AssetType.HOST);ReflectionTestUtils.setField(asset,"id",UUID.randomUUID());
  InventoryComponent component=new InventoryComponent();component.setAsset(asset);ReflectionTestUtils.setField(component,"id",UUID.randomUUID());
  Vulnerability vulnerability=new Vulnerability();vulnerability.setId(UUID.randomUUID());
  Finding candidate=new Finding();candidate.setTenant(tenant);candidate.setAsset(asset);candidate.setComponent(component);candidate.setVulnerability(vulnerability);
  var expected=new FindingCreationService.UpsertResult(candidate,FindingCreationService.UpsertAction.CREATED);
  when(core.upsert(eq(tenant),any(),any(),any())).thenReturn(expected);
  assertSame(expected,adapter.upsert(candidate,f->FindingCreationService.UpsertAction.UNCHANGED));
  verify(core).upsert(eq(tenant),eq(FindingIdentity.software(tenant.getId(),asset.getId(),component.getId(),vulnerability.getId())),any(),any());
 }
 @Test void rejectsHostCandidateWithoutAssetBeforeWriting(){
  var core=mock(FindingCreationService.class);var adapter=new SoftwareFindingCreationService(core);
  Finding candidate=new Finding();Tenant tenant=new Tenant();tenant.setId(UUID.randomUUID());candidate.setTenant(tenant);
  candidate.setComponent(new InventoryComponent());candidate.setVulnerability(new Vulnerability());
  assertThrows(NullPointerException.class,()->adapter.upsert(candidate,f->FindingCreationService.UpsertAction.UNCHANGED));
  verifyNoInteractions(core);
 }
}
