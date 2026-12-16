package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingComment;
import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingDecisionState;
import com.prototype.vulnwatch.domain.FindingEvent;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.FindingCommentRequest;
import com.prototype.vulnwatch.dto.FindingCommentResponse;
import com.prototype.vulnwatch.dto.FindingEventResponse;
import com.prototype.vulnwatch.dto.FindingTimelineResponse;
import com.prototype.vulnwatch.dto.FindingWorkflowUpdateRequest;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingCommentRepository;
import com.prototype.vulnwatch.repo.FindingEventRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.RiskPolicyRepository;
import jakarta.persistence.EntityNotFoundException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class FindingWorkflowService {

    private final FindingRepository findingRepository;
    private final FindingCommentRepository findingCommentRepository;
    private final FindingEventRepository findingEventRepository;
    private final RiskPolicyRepository riskPolicyRepository;
    private final AssetRepository assetRepository;
    private final ObjectMapper objectMapper;
    private final ObjectProvider<AuditEventService> auditEventServiceProvider;
    private final TenantSchemaExecutionService tenantSchemaExecutionService;
    private final FindingListProjectionService findingListProjectionService;
    private final TenantWorkRunner tenantWorkRunner;
    private BackgroundTaskExecutionPolicy backgroundTaskExecutionPolicy = BackgroundTaskExecutionPolicy.allowAll();
    private TransactionTemplate writeTransactionTemplate;
    private CanonicalSuppressionMutationService suppressionMutations;
    private FindingExceptionPolicyService exceptionPolicy;

    @org.springframework.beans.factory.annotation.Autowired
    public void setExceptionPolicy(FindingExceptionPolicyService exceptionPolicy) {
        this.exceptionPolicy = exceptionPolicy;
    }

    public FindingWorkflowService(
            FindingRepository findingRepository,
            FindingCommentRepository findingCommentRepository,
            FindingEventRepository findingEventRepository,
            RiskPolicyRepository riskPolicyRepository,
            AssetRepository assetRepository,
            ObjectMapper objectMapper,
            ObjectProvider<AuditEventService> auditEventServiceProvider,
            TenantSchemaExecutionService tenantSchemaExecutionService,
            FindingListProjectionService findingListProjectionService,
            TenantWorkRunner tenantWorkRunner
    ) {
        this.findingRepository = findingRepository;
        this.findingCommentRepository = findingCommentRepository;
        this.findingEventRepository = findingEventRepository;
        this.riskPolicyRepository = riskPolicyRepository;
        this.assetRepository = assetRepository;
        this.objectMapper = objectMapper;
        this.auditEventServiceProvider = auditEventServiceProvider;
        this.tenantSchemaExecutionService = tenantSchemaExecutionService;
        this.findingListProjectionService = findingListProjectionService;
        this.tenantWorkRunner = tenantWorkRunner;
    }

    @org.springframework.beans.factory.annotation.Autowired
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        if (transactionManager == null) {
            this.writeTransactionTemplate = null;
            return;
        }
        this.writeTransactionTemplate = new TransactionTemplate(transactionManager);
        this.writeTransactionTemplate.setReadOnly(false);
        this.writeTransactionTemplate.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public void setSuppressionMutations(CanonicalSuppressionMutationService suppressionMutations) {
        this.suppressionMutations = suppressionMutations;
    }

    private RequestActorService requestActors;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setRequestActors(RequestActorService requestActors) {
        this.requestActors = requestActors;
    }

    @org.springframework.beans.factory.annotation.Autowired
    public void setBackgroundTaskExecutionPolicy(BackgroundTaskExecutionPolicy backgroundTaskExecutionPolicy) {
        this.backgroundTaskExecutionPolicy = backgroundTaskExecutionPolicy == null
                ? BackgroundTaskExecutionPolicy.allowAll()
                : backgroundTaskExecutionPolicy;
    }

    private InvestigationOwnershipRules ownershipRules;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setOwnershipRules(InvestigationOwnershipRules ownershipRules) {
        this.ownershipRules = ownershipRules;
    }

    @Transactional
    public Finding updateWorkflow(UUID findingId, FindingWorkflowUpdateRequest request) {
        rejectFreeTextAssignee(request);
        Finding finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new EntityNotFoundException("Finding not found: " + findingId));
        requireActiveAssignee(finding, request);
        applyWorkflowUpdate(finding, request);
        finding.touch();
        audit("finding.workflow.updated", "finding", finding.getId().toString(), null);
        Finding saved = findingRepository.save(finding);
        findingListProjectionService.refreshTenantWithSource(saved.getTenant());
        return saved;
    }

    /** What a bulk update did: the number of rows applied. */
    public record BulkOutcome(int updated) { }

    @Transactional
    public int updateWorkflowBulk(List<Finding> findings, FindingWorkflowUpdateRequest request) {
        return updateWorkflowBulkOutcome(findings, request).updated();
    }

    /**
     * One request, one assignee validation. Every applied row goes through {@link #applyWorkflowUpdate}, the same
     * writers as a single update.
     */
    @Transactional
    public BulkOutcome updateWorkflowBulkOutcome(List<Finding> findings, FindingWorkflowUpdateRequest request) {
        rejectFreeTextAssignee(request);
        if (!findings.isEmpty()) requireActiveAssignee(findings.get(0), request);
        List<Finding> applied = new ArrayList<>();
        for (Finding finding : findings) {
            applyWorkflowUpdate(finding, request);
            finding.touch();
            applied.add(finding);
        }
        if (!applied.isEmpty()) {
            findingRepository.saveAll(applied);
            findingListProjectionService.refreshTenantWithSource(applied.get(0).getTenant());
        }
        if (!findings.isEmpty()) {
            audit("finding.workflow.bulk_updated", "finding", null,
                    "{\"updated\":" + applied.size() + "}");
        }
        return new BulkOutcome(applied.size());
    }

    @Transactional
    public int updateWorkflowBulkByIds(List<UUID> findingIds, FindingWorkflowUpdateRequest request) {
        return updateWorkflowBulk(findingRepository.findAllById(findingIds), request);
    }

    @Transactional
    public BulkOutcome updateWorkflowBulkOutcomeByIds(List<UUID> findingIds, FindingWorkflowUpdateRequest request) {
        return updateWorkflowBulkOutcome(findingRepository.findAllById(findingIds), request);
    }

    /** The assignee is a workspace member (tenant V96 dropped the free-text findings.assigned_to). */
    private static void rejectFreeTextAssignee(FindingWorkflowUpdateRequest request) {
        if (request.assignedTo() != null) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST,
                    "assignedTo is not accepted; use assigneePrincipalId");
        }
    }

    private void requireActiveAssignee(Finding finding, FindingWorkflowUpdateRequest request) {
        if (request.assigneePrincipalId() == null || ownershipRules == null) return;
        UUID tenantId = finding.getTenant() != null && finding.getTenant().getId() != null
                ? finding.getTenant().getId() : TenantContext.getCurrentTenantId();
        ownershipRules.requireActiveMember(tenantId, request.assigneePrincipalId(), "assigneePrincipalId");
    }

    private org.springframework.jdbc.core.JdbcTemplate membershipJdbc;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setMembershipJdbc(org.springframework.jdbc.core.JdbcTemplate jdbc) {
        this.membershipJdbc = jdbc;
    }

    /**
     * Permanently deletes findings. A finding that is a campaign member cannot be deleted: membership history is never
     * cascaded away (Phase 0B §4.13, FK {@code RESTRICT}), so the request is refused with 409 and nothing is deleted.
     */
    @Transactional
    public int bulkDelete(List<UUID> findingIds) {
        if (findingIds == null || findingIds.isEmpty()) {
            return 0;
        }
        List<Finding> findings = findingRepository.findAllById(findingIds);
        if (findings.isEmpty()) {
            return 0;
        }
        requireNoCampaignMembers(findings.stream().map(Finding::getId).toList());
        // Delete child records first to satisfy FK constraints
        for (Finding finding : findings) {
            findingCommentRepository.deleteAll(findingCommentRepository.findByFindingOrderByCreatedAtAsc(finding));
            findingEventRepository.deleteAll(findingEventRepository.findByFindingOrderByCreatedAtAsc(finding));
        }
        try {
            findingRepository.deleteAll(findings);
            findingRepository.flush();
        } catch (org.springframework.dao.DataIntegrityViolationException referenced) {
            // A member was added between the check above and the delete.
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.CONFLICT,
                    "A finding is referenced by a campaign or another record and cannot be deleted", referenced);
        }
        findingListProjectionService.refreshTenantWithSource(findings.get(0).getTenant());
        audit("finding.bulk_deleted", "finding", null,
                "{\"deleted\":" + findings.size() + "}");
        return findings.size();
    }

    private void requireNoCampaignMembers(List<UUID> ids) {
        if (membershipJdbc == null || ids.isEmpty()) return;
        Integer members = membershipJdbc.queryForObject(
                "SELECT count(DISTINCT finding_id) FROM campaign_findings WHERE finding_id = ANY (?::uuid[])", Integer.class,
                "{" + ids.stream().map(UUID::toString).collect(java.util.stream.Collectors.joining(",")) + "}");
        if (members != null && members > 0) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.CONFLICT,
                    members + " selected finding(s) are campaign members and cannot be deleted; close them instead");
        }
    }

    private void applyWorkflowUpdate(Finding finding, FindingWorkflowUpdateRequest request) {
        String actor = actor(request.actor());
        Instant now = Instant.now();

        if (request.assigneePrincipalId() != null) {
            applyAssigneePrincipal(finding, request.assigneePrincipalId(), request.dueAt(), actor, now);
        }

        if (request.dueAt() != null) {
            finding.setDueAt(request.dueAt());
            finding.setDueAtManual(true);
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("dueAt", finding.getDueAt());
            appendEvent(
                    finding,
                    "DUE_DATE_UPDATED",
                    actor,
                    "Finding due date updated",
                    details);
        }

        if (request.status() != null && !request.status().isBlank()) {
            FindingStatus nextStatus = FindingStatus.valueOf(request.status().trim().toUpperCase());
            FindingStatus previousStatus = finding.getStatus();
            if (MaliciousAdvisories.awaitingRotation(finding)
                    && (nextStatus == FindingStatus.RESOLVED || nextStatus == FindingStatus.AUTO_CLOSED)) {
                throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.CONFLICT,
                        "Confirm credential rotation to close this malicious package finding");
            }
            if (nextStatus == FindingStatus.SUPPRESSED) {
                applyDirectSuppression(finding, request, null, null, actor);
                clearClosureMetadata(finding);
            } else {
                finding.setStatus(nextStatus);
                suppressionMutations.clearMetadata(finding, actor, "SUPPRESSION_CLEARED",
                        "Suppression metadata cleared by workflow transition");
                if (nextStatus == FindingStatus.OPEN) {
                    clearClosureMetadata(finding);
                } else if (nextStatus == FindingStatus.RESOLVED) {
                    applyClosureMetadata(finding, FindingCloseReason.MANUAL_FIXED, actor, null, now);
                } else if (nextStatus == FindingStatus.AUTO_CLOSED) {
                    applyClosureMetadata(finding, FindingCloseReason.MANUAL_ACCEPTED_RISK, actor, null, now);
                }
            }
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("from", previousStatus.name());
            details.put("to", nextStatus.name());
            details.put("suppressionReason", finding.getSuppressionReason());
            details.put("suppressedUntil", finding.getSuppressedUntil());
            details.put("exceptionType", finding.getExceptionType() == null ? null : finding.getExceptionType().name());
            appendEvent(
                    finding,
                    "STATUS_CHANGED",
                    actor,
                    "Finding status changed",
                    details);
        } else if (request.suppressionReason() != null || request.suppressedUntil() != null) {
            applyDirectSuppression(finding, request, finding.getSuppressedByRuleId(), finding.getSuppressedByRuleName(), actor);
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("suppressionReason", finding.getSuppressionReason());
            details.put("suppressedUntil", finding.getSuppressedUntil());
            appendEvent(
                    finding,
                    "SUPPRESSION_UPDATED",
                    actor,
                    "Suppression metadata updated",
                    details);
        }

        if (request.decisionState() != null && !request.decisionState().isBlank()) {
            FindingDecisionState previousDecision = finding.getDecisionState();
            FindingDecisionState nextDecision = FindingDecisionState.valueOf(request.decisionState().trim().toUpperCase());
            finding.setDecisionState(nextDecision);
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("from", previousDecision == null ? null : previousDecision.name());
            details.put("to", nextDecision.name());
            appendEvent(finding, "DECISION_STATE_CHANGED", actor, "Finding decision state changed", details);
        }
    }

    /**
     * Release 3 F8: the manual finding assignee is an application principal (already validated as an active member). This
     * writes only {@code findings.assignee_principal_id}; the owner team, subject and claims are not touched. The event
     * carries stable IDs only.
     */
    /** The single writer of {@code findings.assignee_principal_id}; the manual-finding path calls it too. */
    void assignPrincipal(UUID findingId, UUID principalId) {
        if (membershipJdbc != null) {
            membershipJdbc.update("UPDATE findings SET assignee_principal_id = ? WHERE id = ?", principalId, findingId);
        }
    }

    private void applyAssigneePrincipal(Finding finding, UUID principalId, Instant dueAt, String actor, Instant now) {
        UUID previous = finding.getAssigneePrincipalId();
        if (principalId.equals(previous)) return; // unchanged: no write and no ASSIGNED event
        assignPrincipal(finding.getId(), principalId);
        finding.setAssigneePrincipalId(principalId);
        finding.setAssignedBy(actor);
        finding.setAssignedAt(now);
        if (dueAt != null) {
            finding.setDueAt(dueAt);
            finding.setDueAtManual(true);
        }
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("previousAssigneePrincipalId", previous == null ? null : previous.toString());
        details.put("assigneePrincipalId", principalId.toString());
        details.put("dueAt", finding.getDueAt());
        appendEvent(finding, "ASSIGNED", actor, "Finding assignee updated", details);
    }

    /**
     * One path for a direct SUPPRESSED update, single and bulk: validate the type and expiry against the tenant's
     * exception policy, then let the canonical writer persist it. The type is stored on the finding; the reason is
     * kept verbatim, never prefixed. A missing type is DEFERRED unless the finding is already suppressed.
     */
    private void applyDirectSuppression(Finding finding, FindingWorkflowUpdateRequest request, UUID ruleId, String ruleName,
                                        String actor) {
        FindingExceptionType type = parseExceptionType(request.exceptionType());
        if (type == null) {
            type = finding.getStatus() == FindingStatus.SUPPRESSED && finding.getExceptionType() != null
                    ? finding.getExceptionType() : FindingExceptionType.DEFERRED;
        }
        if (exceptionPolicy == null) {
            throw new IllegalStateException("The finding exception policy is not configured");
        }
        // An edit that does not resend the control is checked against, and keeps, the stored one.
        String control = trimToNull(request.compensatingControl());
        if (control == null && type == FindingExceptionType.ACCEPTED_RISK && finding.getStatus() == FindingStatus.SUPPRESSED
                && finding.getExceptionType() == FindingExceptionType.ACCEPTED_RISK) {
            control = finding.getCompensatingControl();
        }
        exceptionPolicy.check(finding, type, request.suppressedUntil(), SuppressionMutationSource.DIRECT_TENANT_ADMIN, control);
        suppressionMutations.suppress(finding, type, trimToNull(request.suppressionReason()), request.suppressedUntil(),
                ruleId, ruleName, SuppressionMutationSource.DIRECT_TENANT_ADMIN, actor, control);
    }

    private static FindingExceptionType parseExceptionType(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return FindingExceptionType.valueOf(value.trim().toUpperCase());
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("Unknown exception type");
        }
    }

    private void audit(String action, String targetType, String targetId, String detailsJson) {
        AuditEventService auditEventService = auditEventServiceProvider.getIfAvailable();
        if (auditEventService != null) {
            auditEventService.record(action, targetType, targetId, detailsJson);
        }
    }

    @Transactional
    public FindingCommentResponse addComment(UUID findingId, FindingCommentRequest request) {
        Finding finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new EntityNotFoundException("Finding not found: " + findingId));
        FindingComment comment = new FindingComment();
        comment.setFinding(finding);
        comment.setAuthor(request.author().trim());
        comment.setBody(request.body().trim());
        comment = findingCommentRepository.save(comment);
        appendEvent(
                finding,
                "COMMENT_ADDED",
                request.author().trim(),
                "Workflow comment added",
                Map.of("commentId", comment.getId()));
        return new FindingCommentResponse(comment.getId(), comment.getAuthor(), comment.getBody(), comment.getCreatedAt());
    }

    @Transactional(readOnly = true)
    public FindingTimelineResponse getTimeline(UUID findingId) {
        Finding finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new EntityNotFoundException("Finding not found: " + findingId));
        List<FindingEventResponse> events = findingEventRepository.findByFindingOrderByCreatedAtAsc(finding).stream()
                .map(event -> new FindingEventResponse(
                        event.getId(),
                        event.getEventType(),
                        event.getActor(),
                        event.getSummary(),
                        event.getDetailsJson(),
                        event.getCreatedAt()))
                .toList();
        List<FindingCommentResponse> comments = findingCommentRepository.findByFindingOrderByCreatedAtAsc(finding).stream()
                .map(comment -> new FindingCommentResponse(
                        comment.getId(),
                        comment.getAuthor(),
                        comment.getBody(),
                        comment.getCreatedAt()))
                .toList();
        return new FindingTimelineResponse(findingId, events, comments);
    }

    @Transactional
    public void appendEvent(Finding finding, String eventType, String actor, String summary, Map<String, Object> details) {
        FindingEvent event = new FindingEvent();
        event.setFinding(finding);
        event.setEventType(eventType);
        event.setActor(actor(actor));
        event.setSummary(summary);
        event.setDetailsJson(toJson(details));
        findingEventRepository.save(event);
    }

    public void markObserved(Finding finding, Instant observedAt, UUID observedRunId) {
        if (finding == null) {
            return;
        }
        finding.setLastObservedAt(observedAt);
        finding.setLastObservedRunId(observedRunId);
        finding.setConsecutiveMisses(0);
        finding.setAutoCloseEligibleAt(null);
    }

    public void reopenByObservation(Finding finding, Instant observedAt, UUID observedRunId) {
        FindingStatus previousStatus = finding.getStatus();
        finding.setStatus(FindingStatus.OPEN);
        finding.setDecisionState(FindingDecisionState.AFFECTED);
        clearClosureMetadata(finding);
        markObserved(finding, observedAt, observedRunId);
        finding.touch();
        appendEvent(
                finding,
                "REOPENED_BY_OBSERVATION",
                "system",
                "Finding reopened because the affected subject was observed again",
                Map.of(
                        "fromStatus", previousStatus.name(),
                        "observedAt", observedAt
                ));
    }

    public void resolveByVerifiedReassessment(
            Finding finding,
            UUID assessmentId,
            Instant observedAt,
            UUID observedRunId
    ) {
        if (finding == null || finding.getStatus() == FindingStatus.RESOLVED) {
            return;
        }
        FindingStatus previousStatus = finding.getStatus();
        finding.setStatus(FindingStatus.RESOLVED);
        finding.setDecisionState(FindingDecisionState.FIXED);
        finding.setAssessmentId(assessmentId);
        suppressionMutations.clearMetadata(finding, "ai-grid-reassessment", "SUPPRESSION_CLEARED_REMEDIATION",
                "Suppression metadata cleared after verified remediation");
        markObserved(finding, observedAt, observedRunId);
        applyClosureMetadata(finding, FindingCloseReason.VERIFIED_REMEDIATION,
                "ai-grid-reassessment", null, observedAt);
        finding.touch();
        appendEvent(
                finding,
                "RESOLVED_BY_VERIFIED_REASSESSMENT",
                "ai-grid-reassessment",
                "Finding resolved after a complete reassessment verified remediation",
                Map.of(
                        "fromStatus", previousStatus.name(),
                        "assessmentId", assessmentId,
                        "observedAt", observedAt
                ));
    }

    public void autoCloseFinding(
            Finding finding,
            FindingCloseReason reason,
            String summary,
            Map<String, Object> details,
            Instant closedAt
    ) {
        if (finding == null || finding.getStatus() == FindingStatus.AUTO_CLOSED) {
            return;
        }
        if (holdMaliciousOpen(finding, reason, details)) {
            return;
        }
        FindingStatus previousStatus = finding.getStatus();
        finding.setStatus(FindingStatus.AUTO_CLOSED);
        finding.setDecisionState(FindingDecisionState.NOT_AFFECTED);
        suppressionMutations.clearMetadata(finding, "system", "SUPPRESSION_CLEARED_AUTO_CLOSE",
                "Suppression metadata cleared during auto-close");
        applyClosureMetadata(finding, reason, "system", null, closedAt);
        finding.touch();
        Map<String, Object> eventDetails = new LinkedHashMap<>();
        eventDetails.put("fromStatus", previousStatus.name());
        eventDetails.put("toStatus", FindingStatus.AUTO_CLOSED.name());
        eventDetails.put("closedReason", reason.name());
        if (details != null) {
            eventDetails.putAll(details);
        }
        appendEvent(
                finding,
                "AUTO_CLOSED",
                "system",
                summary == null || summary.isBlank() ? "Finding auto-closed" : summary,
                eventDetails);
    }

    /**
     * A malicious package is fixed by removal and credential rotation, not by its disappearing, so an open malicious
     * finding is never closed automatically (decision December 12, 2026). When a complete scan no longer reports the
     * package ({@code AUTO_COMPONENT_REMOVED}, {@code AUTO_NOT_OBSERVED}) it moves to {@code REMOVED_PENDING_ROTATION}
     * and the owner closes it with an attestation. A source that stops reporting (asset retired or inactive) proves
     * nothing, so the finding just stays open. A disabled source keeps the normal behaviour.
     *
     * @return true when the caller must not close the finding
     */
    public boolean holdMaliciousOpen(Finding finding, FindingCloseReason reason, Map<String, Object> details) {
        if (finding == null || finding.getStatus() != FindingStatus.OPEN || !MaliciousAdvisories.isMalicious(finding)
                || reason == FindingCloseReason.AUTO_SOURCE_DISABLED) {
            return false;
        }
        boolean removed = reason == FindingCloseReason.AUTO_COMPONENT_REMOVED || reason == FindingCloseReason.AUTO_NOT_OBSERVED;
        if (removed && !MaliciousAdvisories.awaitingRotation(finding)) {
            finding.setWorkflowSubstate(MaliciousAdvisories.REMOVED_PENDING_ROTATION);
            finding.touch();
            Map<String, Object> eventDetails = new LinkedHashMap<>();
            eventDetails.put("reason", reason.name());
            if (details != null) {
                eventDetails.putAll(details);
            }
            appendEvent(finding, "MALICIOUS_PACKAGE_REMOVED", "system",
                    "Malicious package no longer observed; confirm credential rotation before closing", eventDetails);
        }
        return true;
    }

    /** The package was observed again after removal: the finding is plainly open again. */
    public void clearMaliciousRemoval(Finding finding) {
        if (!MaliciousAdvisories.awaitingRotation(finding)) {
            return;
        }
        finding.setWorkflowSubstate(null);
        finding.touch();
        appendEvent(finding, "MALICIOUS_PACKAGE_REAPPEARED", "system",
                "Malicious package observed again after removal", Map.of());
    }

    /**
     * The owner's close of a malicious finding whose package is gone: they attest that credentials reachable from the
     * affected hosts were rotated and that persistence (start-up hooks, agent configuration) was checked.
     */
    @Transactional
    public Finding attestMaliciousRemoval(UUID findingId, boolean credentialsRotated, boolean persistenceChecked, String note) {
        Finding finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new org.springframework.web.server.ResponseStatusException(
                        org.springframework.http.HttpStatus.NOT_FOUND, "Finding not found"));
        if (!MaliciousAdvisories.isMalicious(finding) || !MaliciousAdvisories.awaitingRotation(finding)
                || finding.getStatus() != FindingStatus.OPEN) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.CONFLICT,
                    "Only an open malicious finding whose package was removed can be closed this way");
        }
        if (!credentialsRotated || !persistenceChecked) {
            throw new IllegalArgumentException("Confirm that credentials were rotated and persistence was checked");
        }
        String trimmedNote = trimToNull(note);
        if (trimmedNote != null && trimmedNote.length() > 2000) {
            throw new IllegalArgumentException("The note must be 2000 characters or fewer");
        }
        // The authenticated principal attests, never a name from the request body.
        String actor = requestActors == null ? "system" : actor(requestActors.currentActor().userId());
        Instant now = Instant.now();
        finding.setStatus(FindingStatus.RESOLVED);
        finding.setWorkflowSubstate(null);
        applyClosureMetadata(finding, FindingCloseReason.MANUAL_FIXED, actor, null, now);
        finding.touch();
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("from", FindingStatus.OPEN.name());
        details.put("to", FindingStatus.RESOLVED.name());
        details.put("credentialsRotated", true);
        details.put("persistenceChecked", true);
        if (trimmedNote != null) {
            details.put("note", trimmedNote);
        }
        appendEvent(finding, "MALICIOUS_REMOVAL_ATTESTED", actor,
                "Owner confirmed removal, credential rotation and persistence check", details);
        Finding saved = findingRepository.save(finding);
        findingListProjectionService.refreshTenantWithSource(saved.getTenant());
        return saved;
    }

    @Scheduled(zone = "UTC", cron = "0 */15 * * * *")
    public void reopenExpiredSuppressions() {
        if (!backgroundTaskExecutionPolicy.allowsBackgroundTask("finding-workflow.reopen-expired-suppressions")) {
            return;
        }
        Instant now = Instant.now();
        tenantWorkRunner.forEachActiveTenant(tenant -> reopenExpiredSuppressionsInTenant(now));
    }

    private void reopenExpiredSuppressionsInTenant(Instant now) {
        List<Finding> expired = findingRepository.findByStatusAndSuppressedUntilBeforeOrderById(FindingStatus.SUPPRESSED, now);
        for (Finding finding : expired) {
            // The canonical mutation records the SUPPRESSION_EXPIRED event itself.
            suppressionMutations.reopen(finding, "system", "SUPPRESSION_EXPIRED",
                    "Suppression expired and finding reopened");
        }
        if (!expired.isEmpty()) {
            findingRepository.saveAll(expired);
            findingListProjectionService.refreshTenantWithSource(expired.get(0).getTenant());
        }
    }

    @Scheduled(zone = "UTC", cron = "0 0 * * * *")
    public void autoCloseFindingsByPolicy() {
        if (!backgroundTaskExecutionPolicy.allowsBackgroundTask("finding-workflow.auto-close-findings")) {
            return;
        }
        Instant now = Instant.now();
        tenantWorkRunner.forEachActiveTenant(tenant -> {
            List<RiskPolicy> policies = riskPolicyRepository.findAllForUpdate();
            runAutoCloseForPolicies(policies, now, false);
        });
    }

    public int executeAutoCloseNow(Tenant tenant) {
        if (tenant == null || tenant.getId() == null) {
            return 0;
        }
        return tenantSchemaExecutionService.run(tenant, () -> executeWrite(() -> {
            RiskPolicy policy = riskPolicyRepository.findTopByOrderByUpdatedAtDesc().orElse(null);
            if (policy == null) {
                return 0;
            }
            return runAutoCloseForPolicyInCurrentTenantSchema(policy, Instant.now(), true);
        }));
    }

    private int runAutoCloseForPolicies(List<RiskPolicy> policies, Instant now, boolean ignoreSchedule) {
        int updated = 0;
        for (RiskPolicy policy : policies) {
            updated += tenantSchemaExecutionService.run(
                    policy.getTenant(),
                    () -> runAutoCloseForPolicyInCurrentTenantSchema(policy, now, ignoreSchedule)
            );
        }
        return updated;
    }

    private int runAutoCloseForPolicyInCurrentTenantSchema(RiskPolicy policy, Instant now, boolean ignoreSchedule) {
        if (!policy.isAutoCloseEnabled() || !policy.isAutoCloseNotObservedEnabled()) {
            return 0;
        }
        if (!ignoreSchedule && !isAutoCloseRunDue(policy, now)) {
            return 0;
        }
        String identifier = trimToNull(policy.getAutoCloseAssetIdentifier());
        List<Finding> findings;
        if (identifier == null) {
            findings = findingRepository.findAutoCloseCandidates(policy.getTenant(), FindingStatus.OPEN, now);
        } else {
            Asset asset = assetRepository.findByIdentifier(identifier).orElse(null);
            if (asset == null) {
                return 0;
            }
            findings = findingRepository.findForMaintenance(FindingStatus.OPEN, asset.getId()).stream()
                    .filter(finding -> finding.getAutoCloseEligibleAt() != null
                            && !finding.getAutoCloseEligibleAt().isAfter(now))
                    .toList();
        }

        List<Finding> toPersist = new ArrayList<>();
        for (Finding finding : findings) {
            if (ApplicationComponentFindingService.grouped(finding)) continue;
            if (finding.getConsecutiveMisses() < policy.getAutoCloseRequiredConsecutiveMisses()) {
                continue;
            }
            autoCloseFinding(
                    finding,
                    FindingCloseReason.AUTO_NOT_OBSERVED,
                    "Finding auto-closed because it was not observed in recent scans",
                    Map.of(
                            "assetIdentifier", identifier == null ? "" : identifier,
                            "autoCloseEligibleAt", finding.getAutoCloseEligibleAt(),
                            "consecutiveMisses", finding.getConsecutiveMisses(),
                            "autoCloseAfterDays", policy.getAutoCloseAfterDays(),
                            "requiredConsecutiveMisses", policy.getAutoCloseRequiredConsecutiveMisses()
                    ),
                    now);
            toPersist.add(finding);
        }
        if (!toPersist.isEmpty()) {
            findingRepository.saveAll(toPersist);
            findingListProjectionService.refreshTenantWithSource(policy.getTenant());
        }
        policy.setAutoCloseLastRunAt(now);
        riskPolicyRepository.save(policy);
        return toPersist.size();
    }

    private boolean isAutoCloseRunDue(RiskPolicy policy, Instant now) {
        if (policy.getAutoCloseLastRunAt() == null) {
            return true;
        }
        int intervalDays = Math.max(1, policy.getAutoCloseRunIntervalDays());
        return !policy.getAutoCloseLastRunAt().plus(Duration.ofDays(intervalDays)).isAfter(now);
    }

    private void applyClosureMetadata(
            Finding finding,
            FindingCloseReason reason,
            String actor,
            UUID ruleId,
            Instant closedAt
    ) {
        finding.setClosedAt(closedAt == null ? Instant.now() : closedAt);
        finding.setClosedBy(actor(actor));
        finding.setClosedReason(reason);
        finding.setClosedRuleId(ruleId);
        finding.setAutoCloseEligibleAt(null);
    }

    private void clearClosureMetadata(Finding finding) {
        finding.setClosedAt(null);
        finding.setClosedBy(null);
        finding.setClosedReason(null);
        finding.setClosedRuleId(null);
        finding.setAutoCloseEligibleAt(null);
    }

    private String actor(String actor) {
        return actor == null || actor.isBlank() ? "system" : actor.trim();
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (Exception e) {
            return "{}";
        }
    }

    private <T> T executeWrite(java.util.function.Supplier<T> work) {
        if (writeTransactionTemplate == null) {
            return work.get();
        }
        return writeTransactionTemplate.execute(status -> work.get());
    }
}
