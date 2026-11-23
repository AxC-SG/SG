package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.controller.CveDetailController.MatchedSoftwareDto;
import com.prototype.vulnwatch.domain.BomComponent;
import com.prototype.vulnwatch.domain.BomComponentVulnerabilityLink;
import com.prototype.vulnwatch.domain.BomComponentWorkflow;
import com.prototype.vulnwatch.domain.BomVulnerabilityRelationType;
import com.prototype.vulnwatch.domain.BomWorkflowStatus;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.BomComponentRepository;
import com.prototype.vulnwatch.repo.BomComponentVulnerabilityLinkRepository;
import com.prototype.vulnwatch.repo.BomComponentWorkflowRepository;
import com.prototype.vulnwatch.repo.BomIngestionRecordRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

/** The CVE detail BOM rows read false positive and accepted risk from the linked finding, never from the stored status. */
@ExtendWith(MockitoExtension.class)
class CveDetailBomExceptionStatusTest {
    @Mock private BomComponentVulnerabilityLinkRepository links;
    @Mock private BomComponentRepository components;
    @Mock private BomComponentWorkflowRepository workflows;
    @Mock private BomIngestionRecordRepository records;
    @Mock private FindingRepository findings;
    @Mock private com.prototype.vulnwatch.repo.AssetRepository assets;
    @Mock private com.prototype.vulnwatch.repo.CiRepository cis;
    @Mock private com.prototype.vulnwatch.repo.SoftwareInstanceRepository instances;
    @InjectMocks private CveDetailQueryFacade facade;

    private final Tenant tenant = new Tenant();
    private final UUID componentId = UUID.randomUUID();
    private final UUID findingId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        tenant.setId(UUID.randomUUID());
        BomComponentVulnerabilityLink link = new BomComponentVulnerabilityLink();
        link.setBomComponentId(componentId);
        link.setVulnerabilityKey("CVE-2099-1");
        when(links.findByTenant_IdAndVulnerabilityKeyAndRelationType(eq(tenant.getId()), eq("CVE-2099-1"),
                eq(BomVulnerabilityRelationType.CVE))).thenReturn(List.of(link));
        BomComponent component = new BomComponent();
        ReflectionTestUtils.setField(component, "id", componentId);
        component.setName("lodash");
        component.setActive(true);
        when(components.findAllById(anyCollection())).thenReturn(List.of(component));
    }

    private MatchedSoftwareDto rowFor(BomWorkflowStatus stored, FindingStatus status, FindingExceptionType type) {
        BomComponentWorkflow workflow = new BomComponentWorkflow();
        workflow.setBomComponentId(componentId);
        workflow.setWorkflowStatus(stored);
        workflow.setFindingId(findingId);
        when(workflows.findByBomComponentIdIn(anyCollection())).thenReturn(List.of(workflow));
        Finding finding = new Finding();
        ReflectionTestUtils.setField(finding, "id", findingId);
        finding.setStatus(status);
        finding.setExceptionType(type);
        when(findings.findAllById(any(Iterable.class))).thenReturn(List.of(finding));
        List<MatchedSoftwareDto> rows = facade.buildBomCorrelatedMatchedSoftware(tenant, "CVE-2099-1", List.of());
        assertThat(rows).hasSize(1);
        return rows.get(0);
    }

    @Test
    void bomWorkflowFalsePositiveComesFromFindingExceptionTypeAtReadTime() {
        // The stored status never held the exception; the linked finding's type decides what the row says.
        MatchedSoftwareDto row = rowFor(BomWorkflowStatus.REMEDIATION_OPEN, FindingStatus.SUPPRESSED, FindingExceptionType.FALSE_POSITIVE);

        assertThat(row.computedImpactReasonDetail).isEqualTo("BOM-backed correlation was marked as false positive.");
    }

    @Test
    void acceptedRiskComesFromFindingExceptionTypeAtReadTime() {
        MatchedSoftwareDto row = rowFor(BomWorkflowStatus.RESOLVED, FindingStatus.SUPPRESSED, FindingExceptionType.ACCEPTED_RISK);

        assertThat(row.computedImpactReasonDetail).isEqualTo("BOM-backed component has been accepted as risk.");
    }

    @Test
    void aStoredLegacyFalsePositiveIsIgnoredOnceTheFindingIsReopened() {
        MatchedSoftwareDto row = rowFor(BomWorkflowStatus.FALSE_POSITIVE, FindingStatus.OPEN, null);

        assertThat(row.computedImpactReasonDetail).isEqualTo("BOM-backed component has entered remediation workflow.");
    }

    @Test
    void aStoredLegacyAcceptedRiskOnAResolvedFindingReadsResolved() {
        MatchedSoftwareDto row = rowFor(BomWorkflowStatus.ACCEPTED_RISK, FindingStatus.RESOLVED, null);

        assertThat(row.computedImpactReasonDetail).isEqualTo("BOM-backed component has been marked resolved.");
    }

    @Test
    void aDeferralIsNotAnExceptionVerdict() {
        MatchedSoftwareDto row = rowFor(BomWorkflowStatus.REMEDIATION_OPEN, FindingStatus.SUPPRESSED, FindingExceptionType.DEFERRED);

        assertThat(row.computedImpactReasonDetail).isEqualTo("BOM-backed component has entered remediation workflow.");
    }
}
