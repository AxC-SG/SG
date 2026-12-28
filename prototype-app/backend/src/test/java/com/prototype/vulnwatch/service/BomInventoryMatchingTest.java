package com.prototype.vulnwatch.service;
import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
class BomInventoryMatchingTest {
    @Test void resolvesFullIdentityInsteadOfAttachingAllVariantsByName() {
        var repo=mock(InventoryComponentRepository.class);
        var service=mock(BomIngestionOrchestrator.class,CALLS_REAL_METHODS);
        ReflectionTestUtils.setField(service,"inventoryComponentRepository",repo);
        ReflectionTestUtils.setField(service,"categorizationService",new BomComponentCategorizationService());
        var tenant=new Tenant();tenant.setId(UUID.randomUUID());var document=new BomIngestionRecord();document.setAssetId(UUID.randomUUID());
        var entry=new BomComponent();entry.setName("display name differs");entry.setVersion("1");entry.setPurl("pkg:maven/org.example/native@1?classifier=linux&type=jar");
        var inventory=new InventoryComponent();
        when(repo.findActiveByTenantAssetAndPurl(tenant.getId(),document.getAssetId(),entry.getPurl())).thenReturn(List.of(inventory));
        assertEquals(List.of(inventory),ReflectionTestUtils.invokeMethod(service,"resolveInventoryMatches",document,tenant,entry));
        verify(repo,never()).findActiveByTenantAssetAndComponentNameVersion(any(),any(),any(),any(),any());
        entry.setComponentType("cryptographic-asset");
        assertEquals(List.of(),ReflectionTestUtils.invokeMethod(service,"resolveInventoryMatches",document,tenant,entry));
    }
}
