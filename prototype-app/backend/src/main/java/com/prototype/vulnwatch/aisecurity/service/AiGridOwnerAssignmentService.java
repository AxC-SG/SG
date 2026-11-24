package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.ownership.ManualAssignmentService;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorization;
import com.prototype.vulnwatch.service.ownership.OwnershipSubjectService;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * {@code PUT /ai-artifacts/{id}/owner} dispatch (Ownership Release 3, E5; phase-0C §2.4). While AI_GRID is not
 * CANONICAL the legacy confirm runs unchanged. Once it is, the call is a manual assignment on the artifact's ownership
 * subject through {@link ManualAssignmentService}, the same single writer the C5 dialog uses; it writes no AI owner
 * column and no finding {@code owner_group}. The canonical branch exists for API compatibility, so a replay must be
 * safe: it needs an {@code Idempotency-Key}, and a retried key records nothing new.
 */
@Service
public class AiGridOwnerAssignmentService {

    private final AiGridOwnerAuthority authority;
    private final AiGridApiService api;
    private final ManualAssignmentService assignments;
    private final OwnershipSubjectService subjects;
    private final OwnershipAuthorization authorization;

    public AiGridOwnerAssignmentService(AiGridOwnerAuthority authority, AiGridApiService api, ManualAssignmentService assignments,
                                        OwnershipSubjectService subjects, OwnershipAuthorization authorization) {
        this.authority = authority;
        this.api = api;
        this.assignments = assignments;
        this.subjects = subjects;
        this.authorization = authorization;
    }

    /** Legacy body {@code {ownerName, reason}}; canonical body {@code {teamId, reason}} plus the idempotency key. */
    public Object putOwner(Tenant tenant, UUID artifactId, String ownerName, UUID teamId, String reason, String idempotencyKey,
                           String actor) {
        if (!authority.canonical()) return api.confirmOwner(tenant, artifactId, ownerName, actor, reason);
        if (!authorization.can("MANUAL_ASSIGN")) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not allowed to assign owners");
        if (teamId == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "teamId is required");
        if (idempotencyKey == null || idempotencyKey.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "An Idempotency-Key header is required");
        }
        UUID subject = subjects.find("AI_ARTIFACT", artifactId.toString(), null).map(OwnershipSubjectService.Subject::id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "AI artifact not found"));
        UUID analyst = assignments.analystPrincipal(actor, authorization.isAdmin()).orElse(null);
        return assignments.assign(subject, "AI_ARTIFACT", teamId, reason, null, idempotencyKey, actor, analyst);
    }
}
