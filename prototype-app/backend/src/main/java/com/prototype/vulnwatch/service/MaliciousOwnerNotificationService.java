package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.client.ResendEmailClient;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantDataCipher;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.ResultSetExtractor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.HtmlUtils;

/**
 * Emails the owner team when a malicious-package finding is created (tenant V101 queues one
 * {@code finding_owner_notification} row per such finding). The owner team and its notification address are resolved
 * when sending, because ownership is linked after the finding is created; a finding without an owner is retried for
 * {@link #OWNER_GRACE} and then recorded as not sent. Every terminal outcome is a finding event
 * ({@code OWNER_NOTIFIED} or {@code OWNER_NOT_NOTIFIED} with the reason), so the finding always says whether its owner
 * was told.
 *
 * <p>Rows are claimed one at a time under a lease ({@code FOR UPDATE SKIP LOCKED}); the provider call runs outside any
 * transaction; the outcome is written only by the holder of the claim. Runs on worker nodes, per active tenant with
 * the tenant context set before each transaction.
 */
@Service
public class MaliciousOwnerNotificationService {

    private static final Logger LOG = LoggerFactory.getLogger(MaliciousOwnerNotificationService.class);
    static final String KIND = "MALICIOUS_PACKAGE";
    /** How long a new finding may wait for its owner link before it is recorded as Unowned. */
    static final Duration OWNER_GRACE = Duration.ofHours(1);
    static final Duration OWNER_RETRY = Duration.ofMinutes(5);
    /** Provider attempts before an unanswered send is recorded as UNKNOWN (backoff stays inside Resend's 24-hour key). */
    static final int MAX_SEND_ATTEMPTS = 8;
    static final int BATCH = 20;

    /** Why a notification was not sent (stored in {@code outcome_reason}). */
    public enum Reason {
        FINDING_CLOSED, OWNER_UNOWNED, OWNER_CONFLICT, EMAIL_NOT_CONFIGURED, TENANT_KEY_NOT_READY, TEAM_HAS_NO_ADDRESS,
        PROVIDER_REJECTED, PROVIDER_NO_ANSWER
    }

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final BackgroundTaskExecutionPolicy background;
    private final TenantService tenants;
    private final TenantSchemaExecutionService scoped;
    private final OwnershipReadAdapter owners;
    private final TeamNamespaceService teams;
    private final TenantDataCipher cipher;
    private final ResendEmailClient email;
    private final FindingRepository findings;
    private final FindingWorkflowService workflow;
    private final String appBaseUrl;

    public MaliciousOwnerNotificationService(JdbcTemplate jdbc, PlatformTransactionManager transactions,
                                             BackgroundTaskExecutionPolicy background, TenantService tenants,
                                             TenantSchemaExecutionService scoped, OwnershipReadAdapter owners,
                                             TeamNamespaceService teams, TenantDataCipher cipher,
                                             ResendEmailClient email, FindingRepository findings,
                                             FindingWorkflowService workflow,
                                             @Value("${app.demo.app-base-url:http://localhost:5173}") String appBaseUrl) {
        this.jdbc = jdbc;
        this.tx = new TransactionTemplate(transactions);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.background = background;
        this.tenants = tenants;
        this.scoped = scoped;
        this.owners = owners;
        this.teams = teams;
        this.cipher = cipher;
        this.email = email;
        this.findings = findings;
        this.workflow = workflow;
        this.appBaseUrl = appBaseUrl == null ? "" : appBaseUrl.replaceAll("/+$", "");
    }

    /** One status row for the finding detail (newest first). */
    public record NotificationView(String kind, String status, String outcomeReason, UUID ownerTeamId,
                                   String ownerTeamName, int attemptCount, Instant createdAt, Instant completedAt) { }

    /** The owner notifications of a finding in the current tenant. */
    public List<NotificationView> forFinding(UUID findingId) {
        return jdbc.query("""
                SELECT n.kind, n.status, n.outcome_reason, n.owner_team_id, t.name, n.attempt_count, n.created_at,
                       n.completed_at
                  FROM finding_owner_notification n
                  LEFT JOIN team t ON t.id = n.owner_team_id
                 WHERE n.finding_id = ?
                 ORDER BY n.created_at DESC
                """, (rs, row) -> new NotificationView(rs.getString(1), rs.getString(2), rs.getString(3),
                rs.getObject(4, UUID.class), rs.getString(5), rs.getInt(6), instant(rs.getTimestamp(7)),
                instant(rs.getTimestamp(8))), findingId);
    }

    @Scheduled(fixedDelayString = "${app.findings.owner-notification.poll-ms:60000}")
    public void poll() {
        if (!background.allowsBackgroundTask("finding-owner-notification.poll")) return;
        for (var tenant : TenantContext.runAsPlatform(tenants::listActiveTenants)) {
            try {
                scoped.run(tenant, this::processCurrentTenant);
            } catch (RuntimeException ex) {
                LOG.warn("Owner notification poll failed for tenant {}: {}", tenant.getId(), ex.getMessage());
            }
        }
    }

    /** Processes up to {@link #BATCH} due notifications of the current tenant; returns how many were handled. */
    public int processCurrentTenant() {
        if (TenantContext.getCurrentTenantId() == null || TenantContext.isPlatformContext()) {
            throw new IllegalStateException("Owner notifications require an explicit tenant context");
        }
        int handled = 0;
        for (int i = 0; i < BATCH; i++) {
            Claim claim = tx.execute(status -> claim());
            if (claim == null) break;
            Outcome outcome;
            try {
                outcome = decide(claim, Instant.now());
            } catch (RuntimeException ex) {
                LOG.warn("Owner notification {} could not be prepared: {}", claim.id(), ex.getMessage());
                outcome = claim.sendAttempts() + 1 >= MAX_SEND_ATTEMPTS
                        ? Outcome.terminal("UNKNOWN", Reason.PROVIDER_NO_ANSWER, null, "PREPARE_FAILED")
                        : Outcome.retry(Duration.ofMinutes(10), "PREPARE_FAILED", true, null);
            }
            Outcome decided = outcome;
            tx.executeWithoutResult(status -> finish(claim, decided));
            handled++;
        }
        return handled;
    }

    // ── decision ─────────────────────────────────────────────────────────────

    Outcome decide(Claim claim, Instant now) {
        Context context = tx.execute(status -> context(claim.findingId()));
        if (context == null || !"OPEN".equals(context.status())) {
            return Outcome.notSent(Reason.FINDING_CLOSED, null);
        }
        boolean young = context.createdAt() != null && context.createdAt().isAfter(now.minus(OWNER_GRACE));
        OwnershipReadAdapter.Summary owner = owners.forFindings(List.of(claim.findingId())).stream().findFirst().orElse(null);
        String ownership = owner == null || owner.ownershipStatus() == null ? "UNOWNED" : owner.ownershipStatus();
        if (!"OWNED".equals(ownership) || owner.ownerTeamId() == null) {
            if (young) return Outcome.retry(OWNER_RETRY, null, false, null);
            return Outcome.notSent("CONFLICT".equals(ownership) ? Reason.OWNER_CONFLICT : Reason.OWNER_UNOWNED, null);
        }
        UUID team = owner.ownerTeamId();
        if (!email.isConfigured()) return Outcome.notSent(Reason.EMAIL_NOT_CONFIGURED, team);
        if (!cipher.readiness(TenantContext.getCurrentTenantId()).ready()) {
            return Outcome.notSent(Reason.TENANT_KEY_NOT_READY, team);
        }
        Optional<String> address = tx.execute(status -> teams.notificationEmail(team));
        if (address == null || address.isEmpty() || address.get().isBlank()) {
            return Outcome.notSent(Reason.TEAM_HAS_NO_ADDRESS, team);
        }
        ResendEmailClient.DeliveryResult result = email.send(email.freeze(
                message(address.get(), context, owner.ownerTeamName()), "scout-malicious-" + claim.id()));
        return switch (result.state()) {
            case SENT -> Outcome.sent(team, result.providerMessageId());
            case FAILED -> Outcome.terminal("FAILED", Reason.PROVIDER_REJECTED, team, result.detail());
            case SKIPPED -> Outcome.notSent(Reason.EMAIL_NOT_CONFIGURED, team);
            default -> claim.sendAttempts() + 1 >= MAX_SEND_ATTEMPTS
                    ? Outcome.terminal("UNKNOWN", Reason.PROVIDER_NO_ANSWER, team, result.detail())
                    : Outcome.retry(Duration.ofSeconds(Math.min(3600, 60L << Math.min(6, claim.sendAttempts()))),
                            result.detail(), true, team);
        };
    }

    ResendEmailClient.EmailMessage message(String to, Context context, String teamName) {
        String id = context.advisoryId();
        String pkg = context.packageName() + (context.version() == null ? "" : " " + context.version());
        String link = appBaseUrl + "/findings?malicious=true&status=OPEN";
        String subject = "[Malicious package] " + id + " found: " + pkg;
        String text = """
                Scout found a known malicious package on an asset your team owns.

                Finding: %s
                Package: %s (%s)
                Asset: %s
                Owner team: %s

                Upgrading does not fix a malicious package. Treat every host and repository where it ran as compromised:
                1. Remove the package and block this version in your package registry or proxy.
                2. Rotate every credential reachable from the affected host or repository: cloud keys, tokens and AI API keys.
                3. Check for persistence: start-up hooks, coding-agent configuration and scheduled jobs.

                The finding stays open until someone on your team confirms credential rotation in Scout.
                Open malicious-package findings: %s
                """.formatted(context.displayId(), pkg, id, nullToDash(context.assetName()), nullToDash(teamName), link);
        String html = "<p>Scout found a known malicious package on an asset your team owns.</p>"
                + "<p><strong>Finding:</strong> " + esc(context.displayId()) + "<br><strong>Package:</strong> " + esc(pkg)
                + " (" + esc(id) + ")<br><strong>Asset:</strong> " + esc(nullToDash(context.assetName()))
                + "<br><strong>Owner team:</strong> " + esc(nullToDash(teamName)) + "</p>"
                + "<p>Upgrading does not fix a malicious package. Treat every host and repository where it ran as compromised:</p>"
                + "<ol><li>Remove the package and block this version in your package registry or proxy.</li>"
                + "<li>Rotate every credential reachable from the affected host or repository: cloud keys, tokens and AI API keys.</li>"
                + "<li>Check for persistence: start-up hooks, coding-agent configuration and scheduled jobs.</li></ol>"
                + "<p>The finding stays open until someone on your team confirms credential rotation in Scout.</p>"
                + "<p><a href=\"" + esc(link) + "\">Open malicious-package findings</a></p>";
        return new ResendEmailClient.EmailMessage(to, subject, html, text, Map.of("category", "malicious-package"), null);
    }

    // ── storage ──────────────────────────────────────────────────────────────

    private Claim claim() {
        return jdbc.query("""
                SELECT id, finding_id, attempt_count
                  FROM finding_owner_notification
                 WHERE kind = 'MALICIOUS_PACKAGE'
                   AND ((status = 'PENDING' AND visible_at <= clock_timestamp())
                        OR (status = 'PROCESSING' AND lease_expires_at <= clock_timestamp()))
                 ORDER BY visible_at, id
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
                """, (ResultSetExtractor<Claim>) rs -> {
            if (!rs.next()) return null;
            UUID id = rs.getObject(1, UUID.class);
            UUID token = UUID.randomUUID();
            jdbc.update("""
                    UPDATE finding_owner_notification
                       SET status = 'PROCESSING', claim_token = ?, lease_expires_at = clock_timestamp() + interval '120 seconds'
                     WHERE id = ?""", token, id);
            return new Claim(id, rs.getObject(2, UUID.class), token, rs.getInt(3));
        });
    }

    private Context context(UUID findingId) {
        return jdbc.query("""
                SELECT f.status, f.display_id, f.created_at, v.external_id, c.package_name, c.version,
                       coalesce(a.name, ca.name) AS asset_name
                  FROM findings f
                  JOIN platform.vulnerabilities v ON v.id = f.vulnerability_id
                  LEFT JOIN inventory_components c ON c.id = f.component_id
                  LEFT JOIN assets a ON a.id = f.asset_id
                  LEFT JOIN assets ca ON ca.id = c.asset_id
                 WHERE f.id = ?""", (ResultSetExtractor<Context>) rs -> rs.next()
                ? new Context(rs.getString(1), rs.getString(2), instant(rs.getTimestamp(3)), rs.getString(4),
                        rs.getString(5), rs.getString(6), rs.getString(7))
                : null, findingId);
    }

    private void finish(Claim claim, Outcome outcome) {
        if (outcome.status().equals("PENDING")) {
            jdbc.update("""
                    UPDATE finding_owner_notification
                       SET status = 'PENDING', claim_token = NULL, lease_expires_at = NULL,
                           visible_at = clock_timestamp() + make_interval(secs => ?),
                           attempt_count = attempt_count + ?, last_error_code = ?,
                           owner_team_id = coalesce(?, owner_team_id)
                     WHERE id = ? AND status = 'PROCESSING' AND claim_token = ?""",
                    outcome.retryAfter().toSeconds(), outcome.countsAsSend() ? 1 : 0, outcome.detail(),
                    outcome.ownerTeamId(), claim.id(), claim.token());
            return;
        }
        int changed = jdbc.update("""
                UPDATE finding_owner_notification
                   SET status = ?, outcome_reason = ?, owner_team_id = ?, provider_message_id = ?, last_error_code = ?,
                       attempt_count = attempt_count + ?, claim_token = NULL, lease_expires_at = NULL,
                       completed_at = clock_timestamp()
                 WHERE id = ? AND status = 'PROCESSING' AND claim_token = ?""",
                outcome.status(), outcome.reason() == null ? null : outcome.reason().name(), outcome.ownerTeamId(),
                outcome.providerMessageId(), outcome.detail(), outcome.countsAsSend() ? 1 : 0, claim.id(), claim.token());
        if (changed == 1) record(claim, outcome);
    }

    /** The finding's own record of the outcome. */
    private void record(Claim claim, Outcome outcome) {
        Finding finding = findings.findById(claim.findingId()).orElse(null);
        if (finding == null) return;
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("kind", KIND);
        details.put("status", outcome.status());
        if (outcome.reason() != null) details.put("reason", outcome.reason().name());
        if (outcome.ownerTeamId() != null) details.put("ownerTeamId", outcome.ownerTeamId().toString());
        boolean sent = "SENT".equals(outcome.status());
        workflow.appendEvent(finding, sent ? "OWNER_NOTIFIED" : "OWNER_NOT_NOTIFIED", "system:owner-notification",
                sent ? "The owner team was emailed about the malicious package"
                        : "The owner team was not emailed: " + describe(outcome.reason()), details);
    }

    static String describe(Reason reason) {
        if (reason == null) return "unknown reason";
        return switch (reason) {
            case FINDING_CLOSED -> "the finding was closed before it was sent";
            case OWNER_UNOWNED -> "the finding has no owner team";
            case OWNER_CONFLICT -> "the finding's ownership is in conflict";
            case EMAIL_NOT_CONFIGURED -> "email delivery is not configured";
            case TENANT_KEY_NOT_READY -> "tenant encryption is not ready, so the team address cannot be read";
            case TEAM_HAS_NO_ADDRESS -> "the owner team has no notification address";
            case PROVIDER_REJECTED -> "the email provider rejected the message";
            case PROVIDER_NO_ANSWER -> "the email provider did not confirm delivery";
        };
    }

    private static String esc(String value) {
        return HtmlUtils.htmlEscape(value == null ? "" : value);
    }

    private static String nullToDash(String value) {
        return value == null || value.isBlank() ? "-" : value;
    }

    private static Instant instant(Timestamp timestamp) {
        return timestamp == null ? null : timestamp.toInstant();
    }

    record Claim(UUID id, UUID findingId, UUID token, int sendAttempts) { }

    record Context(String status, String displayId, Instant createdAt, String advisoryId, String packageName,
                   String version, String assetName) { }

    /**
     * @param status       PENDING (retry), SENT, NOT_SENT, FAILED or UNKNOWN
     * @param countsAsSend whether this outcome used a provider attempt (owner waits do not)
     */
    record Outcome(String status, Reason reason, UUID ownerTeamId, String providerMessageId, String detail,
                   Duration retryAfter, boolean countsAsSend) {
        static Outcome sent(UUID team, String messageId) {
            return new Outcome("SENT", null, team, messageId, null, null, true);
        }

        static Outcome notSent(Reason reason, UUID team) {
            return new Outcome("NOT_SENT", reason, team, null, null, null, false);
        }

        static Outcome terminal(String status, Reason reason, UUID team, String detail) {
            return new Outcome(status, reason, team, null, detail, null, true);
        }

        static Outcome retry(Duration after, String detail, boolean countsAsSend, UUID team) {
            return new Outcome("PENDING", null, team, null, detail, after, countsAsSend);
        }
    }
}
