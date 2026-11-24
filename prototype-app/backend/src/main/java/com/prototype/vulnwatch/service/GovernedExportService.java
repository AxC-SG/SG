package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * One governed path for exports (MVP §10.4, Release 3 F5): role check, row quota, a reason when the export carries
 * person columns, one {@code audit_events} row and a watermark header line. The audit payload holds references and
 * counts only (§10.2): never the reason text, recipients or exported values.
 *
 * <p>"PII columns" means a person name, email or employee ID. An export that carries an owner carries both
 * {@code currentOwnerTeam} and {@code ownerTeamAtDecision} (preflight ruling 40).
 */
@Service
public class GovernedExportService {

    /** Longest accepted reason; it is printed on the watermark line. */
    public static final int MAX_REASON_LENGTH = 300;
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cc}\\u2028\\u2029]");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final AuditEventService audit;
    private final TenantQuotaService quota;
    private final RequestActorService actors;

    public GovernedExportService(AuditEventService audit, TenantQuotaService quota, RequestActorService actors) {
        this.audit = audit;
        this.quota = quota;
        this.actors = actors;
    }

    /**
     * What is being exported. {@code details} are reference-and-count fields added to the audit payload; the service
     * adds {@code rowCount}, {@code piiColumns} and {@code reasonProvided}.
     */
    public record Spec(Tenant tenant, String action, String targetType, String targetId, Set<String> allowedRoles, long rows,
                       boolean piiColumns, String reason, Map<String, Object> details) {
        public Spec {
            details = details == null ? Map.of() : details;
        }
    }

    /** Role, reason and quota checks; throws before any export work. Returns the watermark line for the export. */
    public String begin(Spec spec) {
        RequestActor actor = actors.currentActor();
        if (spec.allowedRoles() == null || actor.roles() == null || actor.roles().stream().noneMatch(spec.allowedRoles()::contains)) {
            throw new AccessDeniedException("This role may not export this report");
        }
        String reason = cleanReason(spec.reason());
        if (spec.piiColumns() && reason == null) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "REASON_REQUIRED: an export with person columns needs a reason");
        }
        quota.assertCanExportRows(spec.tenant(), spec.rows());
        return watermark(actor.userId(), Instant.now(), spec.tenant().getSlug(), reason);
    }

    /** Writes the one audit row for a completed export. */
    public void record(Spec spec) {
        Map<String, Object> payload = new LinkedHashMap<>(spec.details());
        payload.put("rowCount", spec.rows());
        payload.put("piiColumns", spec.piiColumns());
        payload.put("reasonProvided", cleanReason(spec.reason()) != null);
        String json;
        try {
            json = JSON.writeValueAsString(payload);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Export audit payload could not be written", ex);
        }
        audit.record(spec.action(), spec.targetType(), spec.targetId(), json);
    }

    /** For text exports: checks, audits and returns the body with the watermark as its first line. */
    public String export(Spec spec, String body) {
        String line = begin(spec);
        record(spec);
        return line + "\n" + body;
    }

    /** {@code Exported by <actor> at <ts> for tenant <slug>; reason: <reason>} on one line, whatever the values hold. */
    public static String watermark(String actor, Instant at, String tenantSlug, String reason) {
        return "Exported by " + oneLine(Objects.requireNonNullElse(actor, "system")) + " at " + at + " for tenant "
                + oneLine(Objects.requireNonNullElse(tenantSlug, "unknown")) + "; reason: " + (reason == null ? "none" : oneLine(reason));
    }

    /**
     * MVP §10.4: control characters (including CR, LF and tab) become spaces so a value cannot start a line, and a value a
     * spreadsheet would read as a formula (leading {@code =}, {@code +}, {@code -} or {@code @}) gets a leading quote.
     */
    public static String escapeCell(String value) {
        if (value == null || value.isEmpty()) return value;
        String flat = CONTROL.matcher(value).replaceAll(" ");
        if (flat.isEmpty()) return flat;
        char first = flat.charAt(0);
        return first == '=' || first == '+' || first == '-' || first == '@' ? "'" + flat : flat;
    }

    private static String oneLine(String value) {
        return CONTROL.matcher(value).replaceAll(" ").strip();
    }

    private static String cleanReason(String reason) {
        if (reason == null || reason.isBlank()) return null;
        String trimmed = reason.strip();
        if (trimmed.length() > MAX_REASON_LENGTH) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Export reason is longer than " + MAX_REASON_LENGTH + " characters");
        }
        return trimmed;
    }
}
