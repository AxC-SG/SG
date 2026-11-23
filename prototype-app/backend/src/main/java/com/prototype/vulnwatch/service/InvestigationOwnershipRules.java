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

    private final JdbcTemplate jdbc;

    public InvestigationOwnershipRules(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void requireActiveLead(UUID tenantId, UUID principalId) {
        List<Boolean> active = jdbc.query("""
                SELECT (m.status = 'ACTIVE' AND u.status = 'ACTIVE')
                  FROM platform.tenant_memberships m JOIN platform.app_users u ON u.id = m.user_id
                 WHERE m.tenant_id = ? AND m.user_id = ?
                """, (rs, i) -> rs.getBoolean(1), tenantId, principalId);
        if (active.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Lead principal not found");
        if (!active.contains(Boolean.TRUE)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "leadPrincipalId is not an active member of this workspace");
        }
    }

    public void requireActiveTeam(UUID teamId) {
        List<String> status = jdbc.queryForList("SELECT status FROM team WHERE id = ?", String.class, teamId);
        if (status.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Team not found");
        if (!"ACTIVE".equals(status.get(0))) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Team is not active");
    }
}
