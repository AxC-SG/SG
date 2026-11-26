package com.prototype.vulnwatch.service;

import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Validation for an investigation's lead principal and coordinating team. A principal with no membership in this
 * workspace (including one from another tenant) and an unknown team are 404; a known but inactive one is 400.
 */
@Component
public class InvestigationOwnershipRules {

    /** The one definition of an active workspace member: an ACTIVE membership of an ACTIVE application user. */
    public static final String ACTIVE_MEMBER_SQL = "m.status = 'ACTIVE' AND u.status = 'ACTIVE'";

    private final JdbcTemplate jdbc;
    private final RequestActorService actors;

    public InvestigationOwnershipRules(JdbcTemplate jdbc, RequestActorService actors) {
        this.jdbc = jdbc;
        this.actors = actors;
    }

    /**
     * MVP section 5: a TENANT_ADMIN may set any lead or coordinator; a SECURITY_ANALYST only within workflow scope, that is
     * when they are the current lead, or when there is no lead yet and the CVE has an open finding assigned to them.
     * Everything is derived server-side from the authenticated caller.
     */
    public void requireMaySetLeadOrTeam(UUID currentLead, String cveExternalId) {
        RequestActor actor = actors.currentActor();
        if (actor.hasRole("TENANT_ADMIN") || actor.actingAsPlatformOwner()) return;
        UUID caller;
        try {
            caller = UUID.fromString(actor.userId());
        } catch (IllegalArgumentException | NullPointerException ex) {
            throw forbidden();
        }
        if (caller.equals(currentLead)) return;
        if (currentLead == null) {
            Boolean assigned = jdbc.queryForObject("""
                    SELECT EXISTS (SELECT 1 FROM findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id
                                    WHERE v.external_id = ? AND f.status = 'OPEN' AND f.assignee_principal_id = ?)
                    """, Boolean.class, cveExternalId, caller);
            if (Boolean.TRUE.equals(assigned)) return;
        }
        throw forbidden();
    }

    private static ResponseStatusException forbidden() {
        return new ResponseStatusException(HttpStatus.FORBIDDEN,
                "Analysts can set the lead or coordinating team only when they lead the investigation or have a finding for this CVE assigned to them");
    }

    public void requireActiveLead(UUID tenantId, UUID principalId) {
        requireActiveMember(tenantId, principalId, "leadPrincipalId");
    }

    /** Same rule for any principal field: no membership here is 404, a known but inactive member is 400. */
    public void requireActiveMember(UUID tenantId, UUID principalId, String field) {
        List<Boolean> active = jdbc.query("""
                SELECT (""" + ACTIVE_MEMBER_SQL + """
                )
                  FROM platform.tenant_memberships m JOIN platform.app_users u ON u.id = m.user_id
                 WHERE m.tenant_id = ? AND m.user_id = ?
                """, (rs, i) -> rs.getBoolean(1), tenantId, principalId);
        if (active.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "leadPrincipalId".equals(field) ? "Lead principal not found" : "Principal not found");
        if (!active.contains(Boolean.TRUE)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, field + " is not an active member of this workspace");
        }
    }

    public void requireActiveTeam(UUID teamId) {
        List<String> status = jdbc.queryForList("SELECT status FROM team WHERE id = ?", String.class, teamId);
        if (status.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Team not found");
        if (!"ACTIVE".equals(status.get(0))) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Team is not active");
    }
}
