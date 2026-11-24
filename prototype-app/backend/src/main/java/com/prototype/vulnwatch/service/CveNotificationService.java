package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Consumer;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.CveNotificationRow;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Server-side CVE notification preview and export from canonical owner teams (Release 3 C3, phase-0C §4.4).
 *
 * <p>Recipients are the teams that own at least one OPEN finding of the CVE, read through {@link OwnershipReadAdapter}
 * (CAMPAIGNS wave, CORE canonical, always the live walk). UNOWNED and CONFLICT findings are excluded and counted. The team's notification
 * address is write-only (phase-0B §4.6), so the preview reports only whether one is set ({@code channel = "EMAIL"}).
 * The export re-reads the same targets and returns 409 when its hash differs from the preview's; it writes one
 * {@code NOTIFY_EXPORT} evidence row per team and one audit event, both with IDs and counts only (MVP §10.2). The body
 * keeps the {@code NotifyGroupsPanel} draft shape with the standard-patch template. Every substituted value has its
 * control characters (CR, LF, tab) replaced by spaces, so it cannot start a new line, and is prefixed with a quote when
 * it starts with {@code = + - @} (MVP §10.4). At most {@link #MAX_RECIPIENTS} teams are exported. Nothing is sent.
 */
@Service
public class CveNotificationService {

    public record NotificationRecipient(UUID teamId, String teamName, String channel /* "EMAIL" when the team has an address, else null */,
                                        int assets, int openFindings) { }

    public record NotificationPreview(List<NotificationRecipient> recipients, int excludedUnowned, int excludedConflict,
                                      List<UUID> teamsWithoutChannel, String previewHash) { }

    public record NotificationExport(String fileName, String contentType, String body, UUID evidenceId) { }

    /** Asset names listed per team in the export body; the rest are summarized as "(+N more)". */
    static final int ASSET_NAME_CAP = 500;
    /** Bound on teams in one export (MVP §10.4); a larger CVE returns 422. */
    static final int MAX_RECIPIENTS = 1000;
    private static final java.util.regex.Pattern TOKEN = java.util.regex.Pattern.compile("\\{\\{([a-z_]+)}}");
    private static final java.util.regex.Pattern CONTROL = java.util.regex.Pattern.compile("[\\p{Cc}\\u2028\\u2029]");

    private static final String SUBJECT = "[Patch required] {{cve_id}} affects {{asset_count}} asset(s) – remediate by {{due_date}}";
    private static final String BODY = """
            Hi {{owner_name}},

            This is a routine patch notification. {{asset_count}} asset(s) managed by your team are affected by {{cve_id}} ({{severity}}).

            Affected assets:
            {{asset_list}}

            Please apply available patches by {{due_date}} and confirm remediation via the security portal.

            Regards,
            Security Operations""";
    private static final Set<String> EXPORT_ROLES = Set.of("TENANT_ADMIN", "SECURITY_ANALYST");

    private final JdbcTemplate jdbc;
    private final OwnershipReadAdapter readAdapter;
    private final InvestigationEvidenceService evidence;
    private final GovernedExportService governedExports;
    private final RequestActorService actors;

    public CveNotificationService(JdbcTemplate jdbc, OwnershipReadAdapter readAdapter, InvestigationEvidenceService evidence,
                                  GovernedExportService governedExports, RequestActorService actors) {
        this.jdbc = jdbc;
        this.readAdapter = readAdapter;
        this.evidence = evidence;
        this.governedExports = governedExports;
        this.actors = actors;
    }

    @Transactional(readOnly = true)
    public NotificationPreview preview(Tenant tenant, String cveId) {
        return read(tenant, cveId).preview();
    }

    @Transactional
    public NotificationExport export(Tenant tenant, String cveId, String previewHash) {
        Read read = read(tenant, cveId);
        NotificationPreview preview = read.preview();
        if (previewHash == null || !previewHash.equals(preview.previewHash())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "NOTIFICATION_PREVIEW_CHANGED: owner coverage changed since the preview; preview again");
        }
        if (preview.recipients().size() > MAX_RECIPIENTS) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "TOO_MANY_RECIPIENTS: more than " + MAX_RECIPIENTS + " owner teams");
        }
        if (preview.recipients().isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "NO_RECIPIENTS: no owner team has an open finding for this CVE");
        }
        Long investigationId = evidence.latestOpenInvestigationId(cveId);
        if (investigationId == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "INVESTIGATION_REQUIRED: open an investigation for this CVE before exporting notifications");
        }

        // Release 3 F5: the governed export checks role and quota before any evidence is written and owns the one audit row.
        GovernedExportService.Spec spec = new GovernedExportService.Spec(tenant, "cve_detail.notifications.exported", "cve", cveId,
                EXPORT_ROLES, preview.recipients().size(), false, null, null);
        String watermark = governedExports.begin(spec);

        String severity = jdbc.query("""
                SELECT severity FROM vulnerabilities WHERE external_id = ? AND severity IS NOT NULL
                 ORDER BY CASE upper(severity) WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, severity
                 LIMIT 1""", rs -> rs.next() ? rs.getString(1) : null, cveId);
        String actor = Objects.requireNonNullElse(actors.currentActor().userId(), "system");
        List<String> blocks = new ArrayList<>();
        List<UUID> evidenceIds = new ArrayList<>();
        List<UUID> teamIds = new ArrayList<>();
        int findingCount = 0;
        for (NotificationRecipient recipient : preview.recipients()) {
            CveNotificationRow row = read.teams().get(recipient.teamId());
            String block = block(recipient, row, cveId, severity);
            blocks.add(block);
            evidenceIds.add(evidence.record("NOTIFY_EXPORT", investigationId, cveId, recipient.teamId(), sorted(row.assignmentIds()),
                    recipient.openFindings(), sha256(block), actor));
            teamIds.add(recipient.teamId());
            findingCount += recipient.openFindings();
        }

        Map<String, Object> details = new java.util.LinkedHashMap<>();
        details.put("cveId", cveId);
        details.put("investigationId", investigationId);
        details.put("previewHash", preview.previewHash());
        details.put("recipientCount", teamIds.size());
        details.put("findingCount", findingCount);
        details.put("excludedUnowned", preview.excludedUnowned());
        details.put("excludedConflict", preview.excludedConflict());
        details.put("teamIds", teamIds.stream().map(UUID::toString).toList());
        details.put("evidenceIds", evidenceIds.stream().map(UUID::toString).toList());
        details.put("teamsWithoutChannel", preview.teamsWithoutChannel().stream().map(UUID::toString).toList());
        governedExports.record(new GovernedExportService.Spec(tenant, spec.action(), spec.targetType(), spec.targetId(), spec.allowedRoles(),
                spec.rows(), spec.piiColumns(), spec.reason(), details));

        return new NotificationExport(cveId + "-notification-drafts.txt", "text/plain", watermark + "\n" + String.join("\n\n---\n\n", blocks), evidenceIds.get(0));
    }

    private record Read(NotificationPreview preview, Map<UUID, CveNotificationRow> teams) { }

    private Read read(Tenant tenant, String cveId) {
        if (tenant == null || !Objects.equals(tenant.getId(), TenantContext.getCurrentTenantId())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "CVE not found");
        }
        Integer known = jdbc.queryForObject("SELECT count(*) FROM vulnerabilities WHERE external_id = ?", Integer.class, cveId);
        if (known == null || known == 0) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "CVE not found");

        OwnershipReadAdapter.CveNotificationTargets targets = readAdapter.cveNotificationTargets(Consumer.CAMPAIGNS, cveId, ASSET_NAME_CAP);
        if (!targets.canonical()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "OWNERSHIP_NOT_CANONICAL: notifications from owner teams need canonical CORE ownership");
        }
        Map<UUID, CveNotificationRow> teams = new HashMap<>();
        int unowned = 0;
        int conflict = 0;
        for (CveNotificationRow row : targets.rows()) {
            switch (row.bucket()) {
                case "TEAM" -> teams.put(row.teamId(), row);
                case "CONFLICT" -> conflict += row.openFindings();
                default -> unowned += row.openFindings();
            }
        }

        Map<UUID, TeamInfo> info = teamInfo(List.copyOf(teams.keySet()));
        List<NotificationRecipient> recipients = new ArrayList<>();
        for (CveNotificationRow row : teams.values()) {
            TeamInfo team = info.get(row.teamId());
            if (team == null) continue; // not a team of this tenant
            recipients.add(new NotificationRecipient(row.teamId(), team.name(), team.hasChannel() ? "EMAIL" : null, row.assets(), row.openFindings()));
        }
        recipients.sort(Comparator.comparing(NotificationRecipient::teamName, String.CASE_INSENSITIVE_ORDER)
                .thenComparing(r -> r.teamId().toString()));
        List<UUID> withoutChannel = recipients.stream().filter(r -> r.channel() == null).map(NotificationRecipient::teamId).toList();
        String hash = hash(cveId, recipients, targets.rows());
        return new Read(new NotificationPreview(List.copyOf(recipients), unowned, conflict, withoutChannel, hash), teams);
    }

    private record TeamInfo(String name, boolean hasChannel) { }

    private Map<UUID, TeamInfo> teamInfo(List<UUID> ids) {
        Map<UUID, TeamInfo> info = new HashMap<>();
        if (ids.isEmpty()) return info;
        jdbc.query(con -> {
            var ps = con.prepareStatement("SELECT id, name, notification_email_enc IS NOT NULL AS has_channel FROM team WHERE id = ANY (?)");
            ps.setArray(1, con.createArrayOf("uuid", ids.toArray()));
            return ps;
        }, rs -> {
            info.put(rs.getObject("id", UUID.class), new TeamInfo(rs.getString("name"), rs.getBoolean("has_channel")));
        });
        return info;
    }

    /**
     * Stable IDs only: per bucket its kind, team, counts, finding-set digest and origin assignments, plus each
     * recipient's channel presence. A team rename does not change the hash; any change to which findings are covered does.
     */
    private static String hash(String cveId, List<NotificationRecipient> recipients, List<CveNotificationRow> rows) {
        StringBuilder canonical = new StringBuilder("v2|").append(cveId);
        rows.stream().sorted(Comparator.comparing((CveNotificationRow r) -> r.bucket()).thenComparing(r -> String.valueOf(r.teamId())))
                .forEach(r -> canonical.append('|').append(r.bucket()).append(':').append(r.teamId()).append(':').append(r.assets())
                        .append(':').append(r.openFindings()).append(':').append(r.findingDigest()).append(':').append(sorted(r.assignmentIds())));
        recipients.stream().sorted(Comparator.comparing(r -> r.teamId().toString()))
                .forEach(r -> canonical.append("|ch:").append(r.teamId()).append(':').append(r.channel() != null));
        return sha256(canonical.toString());
    }

    private static String block(NotificationRecipient recipient, CveNotificationRow row, String cveId, String severity) {
        List<String> names = row.assetNames().stream().map(CveNotificationService::escape).toList();
        String assetList = names.isEmpty() ? "(no matched assets)" : String.join("\n", names);
        if (recipient.assets() > names.size() && !names.isEmpty()) assetList += "\n(+" + (recipient.assets() - names.size()) + " more)";
        Map<String, String> tokens = Map.of(
                "owner_name", escape(recipient.teamName()),
                "asset_count", String.valueOf(recipient.assets()),
                "asset_list", assetList,
                "cve_id", escape(cveId),
                "severity", escape(severity == null ? "Unknown" : severity),
                "due_date", "TBD");
        return "Group: " + escape(recipient.teamName()) + "\nSubject: " + apply(SUBJECT, tokens) + "\n\n" + apply(BODY, tokens);
    }

    /** One pass over the template, so a substituted value is never itself scanned for tokens. */
    private static String apply(String template, Map<String, String> tokens) {
        return TOKEN.matcher(template).replaceAll(m -> java.util.regex.Matcher.quoteReplacement(tokens.getOrDefault(m.group(1), m.group())));
    }

    /**
     * MVP §10.4: control characters (C0 and C1, including CR, LF, tab and NEL, and line separators) become spaces so a value cannot start a line, and a
     * value a spreadsheet would read as a formula is prefixed with a quote.
     */
    static String escape(String value) {
        if (value == null || value.isEmpty()) return value;
        String flat = CONTROL.matcher(value).replaceAll(" ");
        char first = flat.charAt(0);
        return first == '=' || first == '+' || first == '-' || first == '@' ? "'" + flat : flat;
    }

    private static List<UUID> sorted(List<UUID> ids) {
        return ids.stream().sorted(Comparator.comparing(UUID::toString)).toList();
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
