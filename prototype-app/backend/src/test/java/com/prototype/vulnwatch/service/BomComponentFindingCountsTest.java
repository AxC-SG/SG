package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.*;
import org.mockito.junit.jupiter.MockitoExtension;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class BomComponentFindingCountsTest {
    @Mock BomComponentWorkflowRepository workflows;
    @Mock FindingRepository findings;
    @Mock AssetRepository assets;
    @Mock InventoryComponentRepository inventory;
    @Mock ComponentVulnerabilityStateRepository states;
    @Mock BomIngestionRecordRepository boms;
    @Mock CbomComponentRepository crypto;
    @Mock CbomRiskFindingRepository cryptoFindings;
    @Mock BomComponentContributionRepository contributions;
    @Mock BomComponentRepository documentComponents;
    @InjectMocks BomInventoryReadService service;

    @Test void applicationCountsImportedCryptoAlongsideSoftwareWithoutInventingCves() {
        Tenant tenant=new Tenant(); tenant.setId(UUID.randomUUID());
        Asset app=new Asset(); org.springframework.test.util.ReflectionTestUtils.setField(app,"id",UUID.randomUUID()); app.setTenant(tenant);
        app.setType(AssetType.APPLICATION); app.setState(AssetState.ACTIVE); app.setName("imported app");
        Asset other=new Asset(); org.springframework.test.util.ReflectionTestUtils.setField(other,"id",UUID.randomUUID()); other.setTenant(tenant);
        other.setType(AssetType.APPLICATION); other.setState(AssetState.ACTIVE); other.setName("other app");
        BomIngestionRecord bom=new BomIngestionRecord(); org.springframework.test.util.ReflectionTestUtils.setField(bom,"id",UUID.randomUUID()); bom.setTenant(tenant);
        bom.setAssetId(app.getId()); bom.setBomType(BomType.CBOM); bom.setIngestedAt(java.time.Instant.now());
        InventoryComponent software=new InventoryComponent(); org.springframework.test.util.ReflectionTestUtils.setField(software,"id",UUID.randomUUID()); software.setAsset(app);
        software.setComponentStatus(InventoryComponentStatus.ACTIVE);
        CbomComponent first=new CbomComponent(); first.setSourceBom(bom);
        CbomComponent second=new CbomComponent(); second.setSourceBom(bom);
        when(assets.findByTenant(tenant)).thenReturn(List.of(app,other));
        when(boms.findByTenant_IdAndStatus(tenant.getId(),BomStatus.ACTIVE)).thenReturn(List.of(bom));
        when(inventory.findByAsset_IdIn(List.of(app.getId(),other.getId()))).thenReturn(List.of(software));
        when(crypto.findByTenant_IdAndSourceBom_IdInAndActiveTrue(tenant.getId(),Set.of(bom.getId()))).thenReturn(List.of(first,second));
        var result=service.getApplicationRisk(tenant);
        var imported=result.stream().filter(r -> r.assetId().equals(app.getId().toString())).findFirst().orElseThrow();
        assertEquals(3,imported.totalComponents());
        assertEquals(0,imported.totalCveCount());
        assertEquals(List.of("CBOM"),imported.bomTypes());
        assertEquals(bom.getIngestedAt().toString(),imported.lastIngestedAt());
        assertEquals(0,result.stream().filter(r -> r.assetId().equals(other.getId().toString())).findFirst().orElseThrow().totalComponents());
    }

    @Test void discoveredWorkflowIsNotAFinding() {
        UUID id = UUID.randomUUID();
        when(workflows.findByBomComponentIdIn(List.of(id))).thenReturn(List.of(workflow(id, null)));
        assertTrue(service.linkedOpenFindings(mock(Tenant.class), List.of(id)).isEmpty());
        verifyNoInteractions(findings);
    }

    @Test void countsDistinctOpenFindingsForTheTenantOnly() {
        UUID component = UUID.randomUUID();
        UUID open = UUID.randomUUID(), closed = UUID.randomUUID(), foreign = UUID.randomUUID();
        Tenant tenant = mock(Tenant.class), other = mock(Tenant.class);
        when(tenant.getId()).thenReturn(UUID.randomUUID());
        when(other.getId()).thenReturn(UUID.randomUUID());
        when(workflows.findByBomComponentIdIn(List.of(component))).thenReturn(List.of(
                workflow(component, open), workflow(component, open), workflow(component, closed), workflow(component, foreign)));
        Finding a = finding(open, tenant, FindingStatus.OPEN);
        Finding b = finding(closed, tenant, FindingStatus.RESOLVED);
        Finding c = mock(Finding.class);
        when(c.getTenant()).thenReturn(other);
        when(findings.findAllById(List.of(open, closed, foreign))).thenReturn(List.of(a,b,c));
        assertEquals(List.of(a), service.linkedOpenFindings(tenant, List.of(component)).get(component));
    }

    private BomComponentWorkflow workflow(UUID component, UUID finding) {
        var w = new BomComponentWorkflow(); w.setBomComponentId(component); w.setFindingId(finding); return w;
    }
    private Finding finding(UUID id, Tenant tenant, FindingStatus status) {
        Finding f = mock(Finding.class); when(f.getTenant()).thenReturn(tenant);
        when(f.getStatus()).thenReturn(status);
        if (status == FindingStatus.OPEN) when(f.getId()).thenReturn(id);
        return f;
    }
}
