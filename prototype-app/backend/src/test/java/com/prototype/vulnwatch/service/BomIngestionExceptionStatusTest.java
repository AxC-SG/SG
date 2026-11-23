package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.BomComponent;
import com.prototype.vulnwatch.domain.BomComponentVulnerabilityLink;
import com.prototype.vulnwatch.domain.BomComponentWorkflow;
import com.prototype.vulnwatch.domain.BomWorkflowStatus;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/** Ingest never writes the legacy FALSE_POSITIVE or ACCEPTED_RISK workflow values. */
class BomIngestionExceptionStatusTest {

    @Test
    void ingestKeepsResolvedForExceptedFindingsAndNeverWritesLegacyValues() {
        for (FindingExceptionType type : List.of(FindingExceptionType.FALSE_POSITIVE, FindingExceptionType.ACCEPTED_RISK)) {
            FindingRepository findings = mock(FindingRepository.class);
            BomIngestionOrchestrator orchestrator = new BomIngestionOrchestrator(null, null, null, null, null, null, null, null,
                    null, null, null, null, null, findings, null, null, null, null, null, null, null, null, null);
            Vulnerability vulnerability = new Vulnerability();
            vulnerability.setExternalId("CVE-2099-1");
            Finding finding = new Finding();
            ReflectionTestUtils.setField(finding, "id", UUID.randomUUID());
            finding.setVulnerability(vulnerability);
            finding.setStatus(FindingStatus.SUPPRESSED);
            finding.setExceptionType(type);
            InventoryComponent inventory = new InventoryComponent();
            ReflectionTestUtils.setField(inventory, "id", UUID.randomUUID());
            when(findings.findByComponent_IdIn(anyCollection())).thenReturn(List.of(finding));
            BomComponent component = new BomComponent();
            ReflectionTestUtils.setField(component, "id", UUID.randomUUID());
            BomComponentVulnerabilityLink link = new BomComponentVulnerabilityLink();
            link.setVulnerabilityKey("CVE-2099-1");

            BomComponentWorkflow workflow = orchestrator.buildProgressedWorkflow(new Tenant(), component, link, List.of(inventory));

            assertThat(workflow.getWorkflowStatus()).as(type.name()).isEqualTo(BomWorkflowStatus.RESOLVED);
        }
    }
}
