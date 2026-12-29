package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.TenantContext;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Crypto rules the platform paused for every tenant ({@code platform.cbom_rule_pauses}). New evaluations read the pauses
 * at once; {@link CbomPolicyRefreshJob} then defers or restores the findings each tenant already has. A tenant's own
 * switches are stored elsewhere and survive a pause.
 */
@Service
public class CbomRulePauseService {
    private static final int MAX_REASON = 500;

    /** The last pause or resume of a rule. */
    public record Change(String ruleId, boolean paused, String reason, String changedBy, Instant changedAt) { }

    /** A rule of the live package; {@code lastChange} is null for a rule that was never paused. */
    public record PlatformRule(String id, String title, String severity, String category, boolean paused, Change lastChange) { }

    private final JdbcTemplate jdbc;
    private final CbomRulePackageRegistry registry;
    private final AuditEventService audit;
    private final com.fasterxml.jackson.databind.ObjectMapper mapper;

    public CbomRulePauseService(JdbcTemplate jdbc, CbomRulePackageRegistry registry, AuditEventService audit,
                                com.fasterxml.jackson.databind.ObjectMapper mapper) {
        this.jdbc = jdbc;
        this.registry = registry;
        this.audit = audit;
        this.mapper = mapper;
    }

    private List<Change> changes() {
        return jdbc.query("select rule_id, paused, reason, changed_by, changed_at from platform.cbom_rule_pauses order by rule_id",
                (rs, row) -> new Change(rs.getString(1), rs.getBoolean(2), rs.getString(3), rs.getString(4), rs.getTimestamp(5).toInstant()));
    }

    public Set<String> pausedRuleIds() {
        return changes().stream().filter(Change::paused).map(Change::ruleId).collect(Collectors.toCollection(LinkedHashSet::new));
    }

    /** Different after every pause and resume; empty when nothing was ever paused. */
    public String fingerprint() {
        return changes().stream().map(change -> change.ruleId() + "@" + change.changedAt()).collect(Collectors.joining(","));
    }

    public List<PlatformRule> rules() {
        return TenantContext.runAsPlatform(() -> {
            Map<String, Change> changes = changes().stream().collect(Collectors.toMap(Change::ruleId, change -> change));
            return live().rules().stream().map(rule -> {
                Change last = changes.get(rule.id());
                return new PlatformRule(rule.id(), rule.title(), rule.severity(), rule.category(), last != null && last.paused(), last);
            }).toList();
        });
    }

    public PlatformRule pause(String ruleId, String reason, String actor) {
        return change(ruleId, true, reason, actor);
    }

    public PlatformRule resume(String ruleId, String reason, String actor) {
        return change(ruleId, false, reason, actor);
    }

    private PlatformRule change(String ruleId, boolean paused, String reason, String actor) {
        String why = reason(reason);
        if (live().rule(ruleId).isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Crypto rule not found");
        int changed = TenantContext.runAsPlatform(() -> paused
                ? jdbc.update("""
                        insert into platform.cbom_rule_pauses (rule_id, paused, reason, changed_by) values (?, true, ?, ?)
                        on conflict (rule_id) do update set paused = true, reason = excluded.reason,
                            changed_by = excluded.changed_by, changed_at = clock_timestamp()
                         where not cbom_rule_pauses.paused
                        """, ruleId, why, actor)
                : jdbc.update("""
                        update platform.cbom_rule_pauses set paused = false, reason = ?, changed_by = ?, changed_at = clock_timestamp()
                         where rule_id = ? and paused
                        """, why, actor, ruleId));
        // Audit rows are written in the caller's own context, never under the platform search path.
        if (changed > 0) audit.record(paused ? "cbom.rule.paused" : "cbom.rule.resumed", "cbom_rule", ruleId, json(Map.of("reason", why)));
        return rules().stream().filter(rule -> rule.id().equals(ruleId)).findFirst().orElseThrow();
    }

    private CbomRulePackageRegistry.RulePackage live() {
        return registry.live(CbomRulePackageService.PACKAGE_ID);
    }

    private static String reason(String value) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException("reason is required");
        if (value.trim().length() > MAX_REASON) throw new IllegalArgumentException("reason must be at most " + MAX_REASON + " characters");
        return value.trim();
    }

    private String json(Object value) {
        try { return mapper.writeValueAsString(value); } catch (Exception e) { throw new IllegalStateException(e); }
    }
}
