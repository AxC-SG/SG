package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingComment;
import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingDecisionState;
import com.prototype.vulnwatch.domain.FindingEvent;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.CbomTenantSettingsRepository;
import com.prototype.vulnwatch.repo.FindingExceptionPolicyRepository;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.dto.FindingCommentRequest;
import com.prototype.vulnwatch.dto.FindingCommentResponse;
import com.prototype.vulnwatch.dto.FindingTimelineResponse;
import com.prototype.vulnwatch.dto.FindingWorkflowUpdateRequest;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingCommentRepository;
import com.prototype.vulnwatch.repo.FindingEventRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.RiskPolicyRepository;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import jakarta.persistence.EntityNotFoundException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class FindingWorkflowServiceTest {

    @Mock private FindingRepository findingRepository;
    @Mock private FindingCommentRepository findingCommentRepository;
    @Mock private FindingEventRepository findingEventRepository;
    @Mock private RiskPolicyRepository riskPolicyRepository;
    @Mock private AssetRepository assetRepository;
    @Mock private ObjectProvider<AuditEventService> auditEventServiceProvider;
    @Mock private TenantSchemaExecutionService tenantSchemaExecutionService;
    @Mock private FindingListProjectionService findingListProjectionService;
    @Mock private TenantWorkRunner tenantWorkRunner;

    @Mock private FindingExceptionPolicyService exceptionPolicy;

    private FindingWorkflowService service;
    private CanonicalSuppressionMutationService mutations;

    @BeforeEach
    void setUp() {
        service = new FindingWorkflowService(
                findingRepository,
                findingCommentRepository,
                findingEventRepository,
                riskPolicyRepository,
                assetRepository,
                new ObjectMapper(),
                auditEventServiceProvider,
                tenantSchemaExecutionService,
                findingListProjectionService,
                tenantWorkRunner
        );
        mutations = TestSuppressionMutations.create();
        service.setSuppressionMutations(mutations);
        service.setExceptionPolicy(exceptionPolicy);
    }

    @Test
    void updateWorkflowThrowsWhenFindingNotFound() {
        UUID missingId = UUID.fromString("ffffffff-ffff-ffff-ffff-ffffffffffff");
        when(findingRepository.findById(missingId)).thenReturn(Optional.empty());

        FindingWorkflowUpdateRequest req = new FindingWorkflowUpdateRequest(
                "RESOLVED", null, null, null, null, null);

        assertThrows(EntityNotFoundException.class, () -> service.updateWorkflow(missingId, req));
    }

    @Test
    void updateWorkflowAppliesStatusChangeToExistingFinding() {
        UUID findingId = UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        Finding finding = new Finding();
        finding.setStatus(FindingStatus.OPEN);
        ReflectionTestUtils.setField(finding, "id", findingId);

        when(findingRepository.findById(findingId)).thenReturn(Optional.of(finding));
        when(findingRepository.save(finding)).thenReturn(finding);
        when(findingEventRepository.save(any(FindingEvent.class))).thenAnswer(inv -> inv.getArgument(0));

        FindingWorkflowUpdateRequest req = new FindingWorkflowUpdateRequest(
                "RESOLVED", null, null, null, null, "analyst@example.com");

        Finding result = service.updateWorkflow(findingId, req);

        assertNotNull(result);
        assertEquals(FindingStatus.RESOLVED, result.getStatus());
        verify(findingRepository).save(finding);
    }

    @Test
    void updateWorkflowRejectsAFreeTextAssigneeBeforeReadingOrWriting() {
        // Tenant V96: the assignee is a workspace member (assigneePrincipalId); free text is no longer stored.
        FindingWorkflowUpdateRequest req = new FindingWorkflowUpdateRequest(
                null, "analyst@example.com", null, null, null, "analyst@example.com");
        org.springframework.web.server.ResponseStatusException rejected = assertThrows(
                org.springframework.web.server.ResponseStatusException.class, () -> service.updateWorkflow(UUID.randomUUID(), req));
        assertEquals(400, rejected.getStatusCode().value());
        assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> service.updateWorkflowBulkOutcome(java.util.List.of(), req));
        org.mockito.Mockito.verifyNoInteractions(findingRepository);
    }

    private Finding openFinding() {
        Finding finding = new Finding();
        finding.setStatus(FindingStatus.OPEN);
        ReflectionTestUtils.setField(finding, "id", UUID.randomUUID());
        org.mockito.Mockito.lenient().when(findingRepository.findById(finding.getId())).thenReturn(Optional.of(finding));
        org.mockito.Mockito.lenient().when(findingRepository.save(finding)).thenReturn(finding);
        org.mockito.Mockito.lenient().when(findingEventRepository.save(any(FindingEvent.class))).thenAnswer(inv -> inv.getArgument(0));
        return finding;
    }

    @Test
    void underInvestigationSetsDecisionState() {
        Finding finding = openFinding();

        service.updateWorkflow(finding.getId(), new FindingWorkflowUpdateRequest(
                null, null, null, null, null, "analyst", null, "under_investigation", null));

        assertEquals(FindingDecisionState.UNDER_INVESTIGATION, finding.getDecisionState());
        assertEquals(FindingStatus.OPEN, finding.getStatus());
    }

    @Test
    void unknownDecisionStateIsRejected() {
        Finding finding = openFinding();

        assertThrows(IllegalArgumentException.class, () -> service.updateWorkflow(finding.getId(),
                new FindingWorkflowUpdateRequest(null, null, null, null, null, "analyst", null, "MAYBE", null)));
    }

    @Test
    void falsePositiveSetsTypeNotReasonPrefix() {
        Finding finding = openFinding();

        service.updateWorkflow(finding.getId(), new FindingWorkflowUpdateRequest(
                "SUPPRESSED", null, null, "Scanner misread the banner", null, "analyst", "FALSE_POSITIVE", null, null));

        verify(exceptionPolicy).check(finding, FindingExceptionType.FALSE_POSITIVE, null,
                SuppressionMutationSource.DIRECT_TENANT_ADMIN, null);
        verify(mutations).suppress(finding, FindingExceptionType.FALSE_POSITIVE, "Scanner misread the banner", null, null, null,
                SuppressionMutationSource.DIRECT_TENANT_ADMIN, "analyst", null);
        assertEquals("Scanner misread the banner", finding.getSuppressionReason());
    }

    @Test
    void missingTypeOnSuppressionIsDeferred() {
        Finding finding = openFinding();
        Instant until = Instant.now().plusSeconds(86400);

        service.updateWorkflow(finding.getId(), new FindingWorkflowUpdateRequest(
                "SUPPRESSED", null, null, "later", until, "analyst"));

        verify(exceptionPolicy).check(finding, FindingExceptionType.DEFERRED, until,
                SuppressionMutationSource.DIRECT_TENANT_ADMIN, null);
    }

    @Test
    void acceptedRiskRequiresExpiryAndControl() {
        FindingExceptionPolicyRepository rows = mock(FindingExceptionPolicyRepository.class);
        when(rows.findByTenantIdAndFindingKindAndSeverity(any(), any(), any())).thenReturn(Optional.empty());
        service.setExceptionPolicy(new FindingExceptionPolicyService(rows, mock(CbomTenantSettingsRepository.class),
                mock(RequestActorService.class)));
        Finding finding = openFinding();
        Tenant tenant = new Tenant();
        tenant.setId(UUID.randomUUID());
        finding.setTenant(tenant);
        finding.setFindingKind("VULNERABILITY");
        Instant until = Instant.now().plusSeconds(86400);

        assertThrows(IllegalArgumentException.class, () -> service.updateWorkflow(finding.getId(),
                new FindingWorkflowUpdateRequest("SUPPRESSED", null, null, "risk", until, "analyst",
                        "ACCEPTED_RISK", null, null)));
        assertThrows(IllegalArgumentException.class, () -> service.updateWorkflow(finding.getId(),
                new FindingWorkflowUpdateRequest("SUPPRESSED", null, null, "risk", null, "analyst",
                        "ACCEPTED_RISK", null, "WAF rule")));
        verify(mutations, never()).suppress(any(), any(), any(), any(), any(), any(), any(), any(), any());
        assertEquals(FindingStatus.OPEN, finding.getStatus());
    }

    @Test
    void autoCloseFindingSetsReasonAndClosureMetadata() {
        Finding finding = new Finding();
        finding.setStatus(FindingStatus.OPEN);
        Instant closedAt = Instant.parse("2026-06-18T12:00:00Z");
        when(findingEventRepository.save(any(FindingEvent.class))).thenAnswer(inv -> inv.getArgument(0));

        service.autoCloseFinding(
                finding,
                FindingCloseReason.AUTO_NOT_OBSERVED,
                "Finding auto-closed because it was not observed",
                java.util.Map.of("consecutiveMisses", 2),
                closedAt);

        assertEquals(FindingStatus.AUTO_CLOSED, finding.getStatus());
        assertEquals(FindingCloseReason.AUTO_NOT_OBSERVED, finding.getClosedReason());
        assertEquals("system", finding.getClosedBy());
        assertEquals(closedAt, finding.getClosedAt());
        verify(findingEventRepository).save(any(FindingEvent.class));
    }

    @Test
    void bulkDeleteByIdsDelegatesToRepository() {
        UUID id1 = UUID.fromString("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
        UUID id2 = UUID.fromString("cccccccc-cccc-cccc-cccc-cccccccccccc");
        List<UUID> ids = List.of(id1, id2);
        Finding f1 = new Finding();
        Finding f2 = new Finding();
        List<Finding> findings = List.of(f1, f2);
        when(findingRepository.findAllById(ids)).thenReturn(findings);
        when(findingCommentRepository.findByFindingOrderByCreatedAtAsc(any(Finding.class))).thenReturn(List.of());
        when(findingEventRepository.findByFindingOrderByCreatedAtAsc(any(Finding.class))).thenReturn(List.of());

        int deleted = service.bulkDelete(ids);

        assertEquals(2, deleted);
        verify(findingRepository).deleteAll(findings);
    }

    @Test
    void bulkDeleteWithEmptyListDeletesNothing() {
        int deleted = service.bulkDelete(List.of());

        assertEquals(0, deleted);
        verify(findingRepository, never()).findAllById(any());
    }

    @Test
    void addCommentPersistsCommentAndReturnsResponse() {
        UUID findingId = UUID.fromString("dddddddd-dddd-dddd-dddd-dddddddddddd");
        Finding finding = new Finding();
        when(findingRepository.findById(findingId)).thenReturn(Optional.of(finding));

        FindingComment savedComment = mock(FindingComment.class);
        when(savedComment.getId()).thenReturn(UUID.randomUUID());
        when(savedComment.getAuthor()).thenReturn("analyst@example.com");
        when(savedComment.getBody()).thenReturn("Investigating patch availability");
        when(savedComment.getCreatedAt()).thenReturn(Instant.now());
        when(findingCommentRepository.save(any(FindingComment.class))).thenReturn(savedComment);
        when(findingEventRepository.save(any(FindingEvent.class))).thenAnswer(inv -> inv.getArgument(0));

        FindingCommentRequest req = new FindingCommentRequest("analyst@example.com", "Investigating patch availability");
        FindingCommentResponse response = service.addComment(findingId, req);

        assertNotNull(response);
        assertEquals("analyst@example.com", response.author());
        assertEquals("Investigating patch availability", response.body());
        verify(findingCommentRepository).save(any(FindingComment.class));
    }

    @Test
    void addCommentThrowsWhenFindingNotFound() {
        UUID missingId = UUID.fromString("eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee");
        when(findingRepository.findById(missingId)).thenReturn(Optional.empty());

        FindingCommentRequest req = new FindingCommentRequest("analyst@example.com", "comment body");

        assertThrows(EntityNotFoundException.class, () -> service.addComment(missingId, req));
        verify(findingCommentRepository, never()).save(any());
    }

    @Test
    void getTimelineReturnsFindingEventsAndComments() {
        UUID findingId = UUID.fromString("ffffffff-ffff-ffff-ffff-000000000001");
        Finding finding = new Finding();
        when(findingRepository.findById(findingId)).thenReturn(Optional.of(finding));
        when(findingEventRepository.findByFindingOrderByCreatedAtAsc(any(Finding.class))).thenReturn(List.of());
        when(findingCommentRepository.findByFindingOrderByCreatedAtAsc(any(Finding.class))).thenReturn(List.of());

        FindingTimelineResponse timeline = service.getTimeline(findingId);

        assertNotNull(timeline);
        assertEquals(findingId, timeline.findingId());
        assertEquals(0, timeline.events().size());
        assertEquals(0, timeline.comments().size());
    }

    // ── Release 3 F8: application principal assignee and owner-group rules ──────────────────────────────

    private static FindingWorkflowUpdateRequest assign(UUID principal) {
        return new FindingWorkflowUpdateRequest(null, null, null, null, null, "analyst", null, null, null, principal);
    }

    private Finding tenantFinding(Tenant tenant) {
        Finding finding = openFinding();
        finding.setTenant(tenant);
        return finding;
    }

    private static Tenant tenantWithId() {
        Tenant tenant = new Tenant();
        ReflectionTestUtils.setField(tenant, "id", UUID.randomUUID());
        return tenant;
    }

    @Test
    void assigneeMustBeActiveMember() {
        Tenant tenant = tenantWithId();
        Finding finding = tenantFinding(tenant);
        UUID principal = UUID.randomUUID();
        InvestigationOwnershipRules rules = mock(InvestigationOwnershipRules.class);
        org.mockito.Mockito.doThrow(new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST,
                "assigneePrincipalId is not an active member of this workspace")).when(rules).requireActiveMember(tenant.getId(), principal, "assigneePrincipalId");
        service.setOwnershipRules(rules);
        org.springframework.jdbc.core.JdbcTemplate jdbc = mock(org.springframework.jdbc.core.JdbcTemplate.class);
        service.setMembershipJdbc(jdbc);

        assertThrows(org.springframework.web.server.ResponseStatusException.class, () -> service.updateWorkflow(finding.getId(), assign(principal)));

        verify(findingRepository, never()).save(any(Finding.class));
        verify(jdbc, never()).update(org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.<Object[]>any());
    }

    @Test
    void assigneeDoesNotChangeOwnership() {
        Tenant tenant = tenantWithId();
        Finding finding = tenantFinding(tenant);
        UUID principal = UUID.randomUUID();
        service.setOwnershipRules(mock(InvestigationOwnershipRules.class));
        org.springframework.jdbc.core.JdbcTemplate jdbc = mock(org.springframework.jdbc.core.JdbcTemplate.class);
        service.setMembershipJdbc(jdbc);
        service.updateWorkflow(finding.getId(), assign(principal));

        assertEquals(principal, finding.getAssigneePrincipalId());
        // The only statement is the assignee column on this finding: no subject, claim or assignment is touched.
        verify(jdbc).update("UPDATE findings SET assignee_principal_id = ? WHERE id = ?", principal, finding.getId());
        org.mockito.Mockito.verifyNoMoreInteractions(jdbc);
    }

    @Test
    void unchangedAssigneeWritesNothingAndRaisesNoEvent() {
        Finding finding = tenantFinding(tenantWithId());
        UUID principal = UUID.randomUUID();
        finding.setAssigneePrincipalId(principal);
        service.setOwnershipRules(mock(InvestigationOwnershipRules.class));
        org.springframework.jdbc.core.JdbcTemplate jdbc = mock(org.springframework.jdbc.core.JdbcTemplate.class);
        service.setMembershipJdbc(jdbc);

        service.updateWorkflow(finding.getId(), assign(principal));

        org.mockito.Mockito.verifyNoInteractions(jdbc);
        verify(findingEventRepository, never()).save(any(FindingEvent.class));
    }
}
