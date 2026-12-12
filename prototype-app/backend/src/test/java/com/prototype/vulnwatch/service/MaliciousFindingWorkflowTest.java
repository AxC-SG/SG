package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingEvent;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.dto.FindingWorkflowUpdateRequest;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingCommentRepository;
import com.prototype.vulnwatch.repo.FindingEventRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.RiskPolicyRepository;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.server.ResponseStatusException;

/** Decision December 12, 2026: a malicious finding is never closed by the package disappearing. */
@ExtendWith(MockitoExtension.class)
class MaliciousFindingWorkflowTest {

    @Mock private FindingRepository findingRepository;
    @Mock private FindingCommentRepository findingCommentRepository;
    @Mock private FindingEventRepository findingEventRepository;
    @Mock private RiskPolicyRepository riskPolicyRepository;
    @Mock private AssetRepository assetRepository;
    @Mock private ObjectProvider<AuditEventService> auditEventServiceProvider;
    @Mock private TenantSchemaExecutionService tenantSchemaExecutionService;
    @Mock private FindingListProjectionService findingListProjectionService;
    @Mock private TenantWorkRunner tenantWorkRunner;
    @Mock private RequestActorService requestActors;

    private FindingWorkflowService service;

    @BeforeEach
    void setUp() {
        service = new FindingWorkflowService(findingRepository, findingCommentRepository, findingEventRepository,
                riskPolicyRepository, assetRepository, new ObjectMapper(), auditEventServiceProvider,
                tenantSchemaExecutionService, findingListProjectionService, tenantWorkRunner);
        service.setSuppressionMutations(TestSuppressionMutations.create());
        service.setRequestActors(requestActors);
        lenient().when(findingEventRepository.save(any(FindingEvent.class))).thenAnswer(inv -> inv.getArgument(0));
    }

    private Finding finding(String externalId) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId(externalId);
        Finding finding = new Finding();
        finding.setStatus(FindingStatus.OPEN);
        finding.setVulnerability(vulnerability);
        ReflectionTestUtils.setField(finding, "id", UUID.randomUUID());
        lenient().when(findingRepository.findById(finding.getId())).thenReturn(Optional.of(finding));
        lenient().when(findingRepository.save(finding)).thenReturn(finding);
        return finding;
    }

    @Test
    void removedMaliciousPackageStaysOpenAwaitingRotation() {
        Finding finding = finding("MAL-2026-1234");

        service.autoCloseFinding(finding, FindingCloseReason.AUTO_COMPONENT_REMOVED, "removed", Map.of(), Instant.now());

        assertEquals(FindingStatus.OPEN, finding.getStatus());
        assertEquals(MaliciousAdvisories.REMOVED_PENDING_ROTATION, finding.getWorkflowSubstate());
        assertNull(finding.getClosedReason());
        ArgumentCaptor<FindingEvent> event = ArgumentCaptor.forClass(FindingEvent.class);
        verify(findingEventRepository).save(event.capture());
        assertEquals("MALICIOUS_PACKAGE_REMOVED", event.getValue().getEventType());
    }

    @Test
    void silentSourceKeepsTheFindingOpenWithoutClaimingRemoval() {
        Finding finding = finding("MAL-2026-1234");

        assertTrue(service.holdMaliciousOpen(finding, FindingCloseReason.AUTO_ASSET_RETIRED, Map.of()));

        assertEquals(FindingStatus.OPEN, finding.getStatus());
        assertNull(finding.getWorkflowSubstate());
        verify(findingEventRepository, never()).save(any());
    }

    @Test
    void ordinaryVulnerabilitiesAndDisabledSourcesCloseAsBefore() {
        Finding cve = finding("CVE-2026-0001");
        service.autoCloseFinding(cve, FindingCloseReason.AUTO_COMPONENT_REMOVED, "removed", Map.of(), Instant.now());
        assertEquals(FindingStatus.AUTO_CLOSED, cve.getStatus());

        Finding malicious = finding("MAL-2026-1234");
        assertFalse(service.holdMaliciousOpen(malicious, FindingCloseReason.AUTO_SOURCE_DISABLED, Map.of()));
    }

    @Test
    void reappearanceClearsTheRemovalStage() {
        Finding finding = finding("MAL-2026-1234");
        finding.setWorkflowSubstate(MaliciousAdvisories.REMOVED_PENDING_ROTATION);

        service.clearMaliciousRemoval(finding);

        assertNull(finding.getWorkflowSubstate());
    }

    @Test
    void manualResolveOfAHeldFindingIsRefused() {
        Finding finding = finding("MAL-2026-1234");
        finding.setWorkflowSubstate(MaliciousAdvisories.REMOVED_PENDING_ROTATION);

        ResponseStatusException refused = assertThrows(ResponseStatusException.class, () -> service.updateWorkflow(
                finding.getId(), new FindingWorkflowUpdateRequest("RESOLVED", null, null, null, null, "analyst")));

        assertEquals(409, refused.getStatusCode().value());
        assertEquals(FindingStatus.OPEN, finding.getStatus());
    }

    @Test
    void attestationClosesWithTheAuthenticatedActor() {
        Finding finding = finding("MAL-2026-1234");
        finding.setWorkflowSubstate(MaliciousAdvisories.REMOVED_PENDING_ROTATION);
        when(requestActors.currentActor()).thenReturn(
                new RequestActor("owner@example.test", false, UUID.randomUUID(), "Tenant", java.util.Set.of("TENANT_ADMIN")));

        service.attestMaliciousRemoval(finding.getId(), true, true, "Rotated the npm token");

        assertEquals(FindingStatus.RESOLVED, finding.getStatus());
        assertEquals(FindingCloseReason.MANUAL_FIXED, finding.getClosedReason());
        assertEquals("owner@example.test", finding.getClosedBy());
        assertNull(finding.getWorkflowSubstate());
    }

    @Test
    void attestationNeedsBothConfirmationsAndTheRemovalStage() {
        Finding held = finding("MAL-2026-1234");
        held.setWorkflowSubstate(MaliciousAdvisories.REMOVED_PENDING_ROTATION);
        assertThrows(IllegalArgumentException.class, () -> service.attestMaliciousRemoval(held.getId(), true, false, null));

        Finding stillPresent = finding("MAL-2026-1234");
        ResponseStatusException refused = assertThrows(ResponseStatusException.class,
                () -> service.attestMaliciousRemoval(stillPresent.getId(), true, true, null));
        assertEquals(409, refused.getStatusCode().value());
    }
}
