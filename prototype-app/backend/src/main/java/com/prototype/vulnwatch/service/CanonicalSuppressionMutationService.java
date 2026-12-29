package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingDecisionState;
import com.prototype.vulnwatch.domain.FindingEvent;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.dto.CampaignDtos.OwnerAtAdd;
import com.prototype.vulnwatch.repo.FindingEventRepository;
import com.prototype.vulnwatch.repo.FindingSuppressionRequestRepository;
import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Service;

/** The only production boundary allowed to mutate canonical Finding suppression fields. */
@Service
public class CanonicalSuppressionMutationService {
    private final FindingExceptionPolicyService exceptionPolicy;
    private final FindingEventRepository eventRepository;
    private final FindingSuppressionRequestRepository requestRepository;
    private final CampaignLedger ownerSnapshots;

    public CanonicalSuppressionMutationService(
            FindingExceptionPolicyService exceptionPolicy,
            FindingEventRepository eventRepository,
            FindingSuppressionRequestRepository requestRepository,
            CampaignLedger ownerSnapshots
    ) {
        this.ownerSnapshots = ownerSnapshots;
        this.exceptionPolicy = exceptionPolicy;
        this.eventRepository = eventRepository;
        this.requestRepository = requestRepository;
    }

    public FindingEvent suppress(
            Finding finding,
            String reason,
            Instant suppressedUntil,
            UUID ruleId,
            String ruleName,
            SuppressionMutationSource source,
            String actor
    ) {
        // Re-suppressing (reason or expiry edit) keeps the existing type; a new suppression is DEFERRED.
        FindingExceptionType type = finding.getStatus() == FindingStatus.SUPPRESSED && finding.getExceptionType() != null
                ? finding.getExceptionType() : FindingExceptionType.DEFERRED;
        return suppress(finding, type, reason, suppressedUntil, ruleId, ruleName, source, actor);
    }

    public FindingEvent suppress(
            Finding finding,
            FindingExceptionType type,
            String reason,
            Instant suppressedUntil,
            UUID ruleId,
            String ruleName,
            SuppressionMutationSource source,
            String actor
    ) {
        return suppress(finding, type, reason, suppressedUntil, ruleId, ruleName, source, actor, null);
    }

    /**
     * As above, also storing the compensating control of an ACCEPTED_RISK. A blank control on a re-suppress of an
     * existing ACCEPTED_RISK keeps the stored one; every other type stores none.
     */
    public FindingEvent suppress(
            Finding finding,
            FindingExceptionType type,
            String reason,
            Instant suppressedUntil,
            UUID ruleId,
            String ruleName,
            SuppressionMutationSource source,
            String actor,
            String compensatingControl
    ) {
        exceptionPolicy.enforce(finding, type == null ? FindingExceptionType.DEFERRED : type, suppressedUntil, source);
        FindingStatus previous = finding.getStatus();
        FindingExceptionType effectiveType = type == null ? FindingExceptionType.DEFERRED : type;
        String control = trimToNull(compensatingControl);
        if (control == null && previous == FindingStatus.SUPPRESSED && finding.getExceptionType() == effectiveType) {
            control = finding.getCompensatingControl();
        }
        finding.setStatus(FindingStatus.SUPPRESSED);
        finding.setExceptionType(effectiveType);
        finding.setCompensatingControl(effectiveType == FindingExceptionType.ACCEPTED_RISK ? control : null);
        finding.setSuppressionReason(trimToNull(reason));
        finding.setSuppressedUntil(suppressedUntil);
        finding.setSuppressedByRuleId(ruleId);
        finding.setSuppressedByRuleName(trimToNull(ruleName));
        finding.setSuppressedByPolicyId(null);
        finding.touch();
        return event(finding, "SUPPRESSED", actor, "Finding suppression applied",
                previous, FindingStatus.SUPPRESSED, source.name(), effectiveType);
    }

    /** Defers a finding only because its AI policy or crypto rule no longer runs; turning the policy on again restores it. */
    public FindingEvent deferForPolicy(Finding finding, String policyId, String reason, String actor) {
        FindingEvent event = suppress(finding, FindingExceptionType.DEFERRED, reason, null, null, null,
                SuppressionMutationSource.POLICY_DISABLED, actor);
        finding.setSuppressedByPolicyId(policyId);
        return event;
    }

    public FindingEvent clearMetadata(Finding finding, String actor, String eventType, String summary) {
        finding.setExceptionType(null);
        finding.setCompensatingControl(null);
        finding.setSuppressionReason(null);
        finding.setSuppressedUntil(null);
        finding.setSuppressedByRuleId(null);
        finding.setSuppressedByRuleName(null);
        finding.setSuppressedByPolicyId(null);
        finding.touch();
        cancelPendingIfResolved(finding, actor);
        return event(finding, eventType, actor, summary, finding.getStatus(), finding.getStatus(), "CLEAR");
    }

    private void cancelPendingIfResolved(Finding finding, String actor) {
        if (finding.getStatus() != FindingStatus.RESOLVED && finding.getStatus() != FindingStatus.AUTO_CLOSED) return;
        requestRepository.findByFinding_IdAndStatus(finding.getId(), "REQUESTED").ifPresent(request -> {
            request.setStatus("CANCELLED");
            request.setDecidedBy(actor == null || actor.isBlank() ? "system" : actor);
            request.setDecidedAt(Instant.now());
            request.setDecisionReason("Finding resolved before suppression decision");
            request.touch();
            requestRepository.save(request);
        });
    }

    public FindingEvent reopen(Finding finding, String actor, String eventType, String summary) {
        FindingStatus previous = finding.getStatus();
        finding.setStatus(FindingStatus.OPEN);
        finding.setDecisionState(FindingDecisionState.AFFECTED);
        finding.setExceptionType(null);
        finding.setCompensatingControl(null);
        finding.setSuppressionReason(null);
        finding.setSuppressedUntil(null);
        finding.setSuppressedByRuleId(null);
        finding.setSuppressedByRuleName(null);
        finding.setSuppressedByPolicyId(null);
        finding.touch();
        return event(finding, eventType, actor, summary, previous, FindingStatus.OPEN, "REOPEN");
    }

    public FindingEvent copySuppression(Finding source, Finding target, String actor) {
        if (source.getStatus() != FindingStatus.SUPPRESSED) {
            return null;
        }
        return suppress(target, source.getExceptionType(), source.getSuppressionReason(), source.getSuppressedUntil(),
                source.getSuppressedByRuleId(), source.getSuppressedByRuleName(),
                SuppressionMutationSource.SYSTEM_COPY, actor, source.getCompensatingControl());
    }

    private FindingEvent event(Finding finding, String type, String actor, String summary,
                               FindingStatus from, FindingStatus to, String source) {
        return event(finding, type, actor, summary, from, to, source, null);
    }

    private FindingEvent event(Finding finding, String type, String actor, String summary,
                               FindingStatus from, FindingStatus to, String source, FindingExceptionType exceptionType) {
        FindingEvent event = new FindingEvent();
        event.setExceptionType(exceptionType);
        if ("SUPPRESSED".equals(type) && finding.getId() != null) {
            // The owner at decision, read live in this transaction (null when the domain is not canonical).
            OwnerAtAdd owner = ownerSnapshots.ownerNow(finding.getId());
            if (owner != null) {
                event.setOwnerSnapshot(owner.teamId(), owner.assignmentId());
            }
        }
        event.setFinding(finding);
        event.setEventType(type);
        event.setActor(actor == null || actor.isBlank() ? "system" : actor);
        event.setSummary(summary);
        event.setDetailsJson("{\"from\":\"" + from + "\",\"to\":\"" + to
                + "\",\"source\":\"" + source + "\"}");
        return eventRepository.save(event);
    }

    private String trimToNull(String value) {
        if (value == null || value.isBlank()) return null;
        return value.trim();
    }
}
