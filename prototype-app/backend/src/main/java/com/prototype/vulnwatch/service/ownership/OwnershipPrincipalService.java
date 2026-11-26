package com.prototype.vulnwatch.service.ownership;

import com.prototype.vulnwatch.service.InvestigationOwnershipRules;
import com.prototype.vulnwatch.service.TenantContext;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Read side of the application-principal picker: active members of the current workspace, by display name only. The
 * membership predicate is {@link InvestigationOwnershipRules#ACTIVE_MEMBER_SQL}, the same one that validates a stored
 * lead or assignee. Email is never selected, searched or returned.
 */
@Service
public class OwnershipPrincipalService {

    public static final int MAX_LIMIT = 25;
    public static final int MAX_QUERY = 100;
    static final String UNNAMED = "Unnamed user";

    public record Principal(UUID id, String displayName) { }

    private final JdbcTemplate jdbc;

    public OwnershipPrincipalService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(readOnly = true)
    public List<Principal> search(String q, Integer limit) {
        String term = q == null ? "" : q.strip();
        if (term.length() > MAX_QUERY) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Search text is too long");
        int bounded = limit == null ? MAX_LIMIT : Math.max(1, Math.min(limit, MAX_LIMIT));
        String pattern = "%" + term.toLowerCase(Locale.ROOT).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
        return jdbc.query(SELECT + " AND lower(coalesce(u.display_name, '')) LIKE ? ESCAPE '\\' ORDER BY lower(coalesce(u.display_name, '')), u.id LIMIT ?",
                (rs, i) -> principal(rs.getObject(1, UUID.class), rs.getString(2)), tenant(), pattern, bounded);
    }

    @Transactional(readOnly = true)
    public Principal get(UUID id) {
        Optional<Principal> found = jdbc.query(SELECT + " AND u.id = ?", (rs, i) -> principal(rs.getObject(1, UUID.class), rs.getString(2)), tenant(), id)
                .stream().findFirst();
        return found.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Principal not found"));
    }

    /**
     * Display names of this workspace's members among {@code ids}, for list rows (a finding's assignee, an
     * investigation's lead). A member whose membership has since ended still reads by name; ids that were never members
     * of this workspace are absent.
     */
    @Transactional(readOnly = true)
    public Map<UUID, String> displayNames(Collection<UUID> ids) {
        List<UUID> distinct = ids == null ? List.of() : ids.stream().filter(Objects::nonNull).distinct().toList();
        if (distinct.isEmpty()) return Map.of();
        UUID tenant = TenantContext.getCurrentTenantId();
        if (tenant == null) return Map.of();
        Map<UUID, String> names = new HashMap<>();
        jdbc.query("SELECT u.id, u.display_name FROM platform.tenant_memberships m JOIN platform.app_users u ON u.id = m.user_id"
                        + " WHERE m.tenant_id = ? AND u.id = ANY(?)",
                rs -> { names.put(rs.getObject(1, UUID.class), principal(null, rs.getString(2)).displayName()); },
                tenant, distinct.toArray(UUID[]::new));
        return names;
    }

    /** One member's display name, or null when {@code id} is null or not a member of this workspace. */
    public String displayName(UUID id) {
        return id == null ? null : displayNames(List.of(id)).get(id);
    }

    private static final String SELECT = "SELECT u.id, u.display_name FROM platform.tenant_memberships m JOIN platform.app_users u ON u.id = m.user_id"
            + " WHERE m.tenant_id = ? AND " + InvestigationOwnershipRules.ACTIVE_MEMBER_SQL;

    private static UUID tenant() {
        UUID tenant = TenantContext.getCurrentTenantId();
        if (tenant == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Principal not found");
        return tenant;
    }

    private static Principal principal(UUID id, String name) {
        return new Principal(id, name == null || name.isBlank() ? UNNAMED : name);
    }
}
