package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.client.ResendEmailClient;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.ManualAssignmentService;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * #183 follow-up: tenant V101 queues one owner notification per new malicious-package finding; the service waits for
 * the owner link, resolves the owner team's address when it sends, and records every outcome on the finding.
 */
@PostgresIntegrationTest
@TestPropertySource(properties = "app.findings.owner-notification.poll-ms=3600000")
class MaliciousOwnerNotificationPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("malicious_owner_notification");
    private static final String PAYMENTS_EMAIL = "payments-sec@example.test";

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private ResendEmailClient email;

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private MaliciousOwnerNotificationService notifications;
    @Autowired private TeamNamespaceService teams;
    @Autowired private ManualAssignmentService assignments;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;

    @BeforeEach
    void setUp() {
        String slug = "malnote-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        when(email.isConfigured()).thenReturn(true);
        when(email.freeze(any(), anyString())).thenAnswer(call -> call.getArgument(0));
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void onlyANewMaliciousFindingIsQueuedAndOnlyOnce() {
        UUID asset = asset("host-a");
        UUID malicious = finding(asset, vulnerability("MAL-2026-" + suffix()));
        finding(asset, vulnerability("CVE-2026-" + (10000 + (int) (Math.random() * 80000))));

        assertThat(jdbc.queryForList("SELECT finding_id FROM finding_owner_notification", UUID.class))
                .containsExactly(malicious);
        assertThat(jdbc.queryForObject("SELECT status FROM finding_owner_notification", String.class)).isEqualTo("PENDING");
    }

    @Test
    void anUnownedFindingWaitsForItsOwnerThenIsRecordedAsNotSent() {
        UUID finding = finding(asset("host-b"), vulnerability("MAL-2026-" + suffix()));

        assertThat(notifications.processCurrentTenant()).isEqualTo(1);
        assertThat(row(finding)).containsEntry("status", "PENDING").containsEntry("attempt_count", 0);
        assertThat(jdbc.queryForObject("SELECT visible_at > now() + interval '4 minutes' FROM finding_owner_notification "
                + "WHERE finding_id = ?", Boolean.class, finding)).as("retried after the owner wait").isTrue();

        // Past the grace period without an owner.
        jdbc.update("UPDATE findings SET created_at = now() - interval '2 hours' WHERE id = ?", finding);
        jdbc.update("UPDATE finding_owner_notification SET visible_at = now() WHERE finding_id = ?", finding);
        notifications.processCurrentTenant();

        assertThat(row(finding)).containsEntry("status", "NOT_SENT").containsEntry("outcome_reason", "OWNER_UNOWNED");
        assertThat(event(finding)).isEqualTo("OWNER_NOT_NOTIFIED");
        verify(email, never()).send(any());
    }

    @Test
    void notSentWhenEmailIsNotConfiguredOrTheTenantKeyIsNotReady() {
        UUID notConfigured = ownedFinding("host-c");
        when(email.isConfigured()).thenReturn(false);
        notifications.processCurrentTenant();
        assertThat(row(notConfigured)).containsEntry("status", "NOT_SENT").containsEntry("outcome_reason", "EMAIL_NOT_CONFIGURED")
                .containsEntry("owner_team_id", payments);

        when(email.isConfigured()).thenReturn(true);
        UUID noKey = ownedFinding("host-d");
        notifications.processCurrentTenant();
        assertThat(row(noKey)).containsEntry("status", "NOT_SENT").containsEntry("outcome_reason", "TENANT_KEY_NOT_READY");

        keys.provision(tenant.getId());
        UUID noAddress = ownedFinding("host-e");
        notifications.processCurrentTenant();
        assertThat(row(noAddress)).containsEntry("status", "NOT_SENT").containsEntry("outcome_reason", "TEAM_HAS_NO_ADDRESS");
        verify(email, never()).send(any());
    }

    @Test
    void emailsTheOwnerTeamAddressAndRecordsItOnTheFinding() {
        keys.provision(tenant.getId());
        teams.setNotificationEmail(payments, PAYMENTS_EMAIL, teams.team(payments).orElseThrow().version(), "admin");
        when(email.send(any())).thenReturn(ResendEmailClient.DeliveryResult.sent("msg-1"));
        UUID finding = ownedFinding("<b>edge</b>");

        notifications.processCurrentTenant();

        assertThat(row(finding)).containsEntry("status", "SENT").containsEntry("provider_message_id", "msg-1")
                .containsEntry("owner_team_id", payments);
        assertThat(event(finding)).isEqualTo("OWNER_NOTIFIED");
        ArgumentCaptor<ResendEmailClient.EmailMessage> sent = ArgumentCaptor.forClass(ResendEmailClient.EmailMessage.class);
        verify(email).send(sent.capture());
        assertThat(sent.getValue().to()).isEqualTo(PAYMENTS_EMAIL);
        assertThat(sent.getValue().subject()).startsWith("[Malicious package] MAL-2026-").contains("litellm 1.82.7");
        assertThat(sent.getValue().text()).contains("Rotate every credential").contains("Owner team: Payments");
        assertThat(sent.getValue().html()).contains("&lt;b&gt;edge&lt;/b&gt;").doesNotContain("<b>edge</b>");
        assertThat(notifications.forFinding(finding)).singleElement()
                .satisfies(view -> {
                    assertThat(view.status()).isEqualTo("SENT");
                    assertThat(view.ownerTeamName()).isEqualTo("Payments");
                });

        // Sent once: a second pass finds nothing due.
        assertThat(notifications.processCurrentTenant()).isZero();
    }

    @Test
    void aProviderWithoutAnAnswerIsRetriedWithBackoff() {
        keys.provision(tenant.getId());
        teams.setNotificationEmail(payments, PAYMENTS_EMAIL, teams.team(payments).orElseThrow().version(), "admin");
        when(email.send(any())).thenReturn(new ResendEmailClient.DeliveryResult(
                ResendEmailClient.DeliveryState.RETRYABLE, null, "HTTP_503"));
        UUID finding = ownedFinding("host-f");

        notifications.processCurrentTenant();

        assertThat(row(finding)).containsEntry("status", "PENDING").containsEntry("attempt_count", 1)
                .containsEntry("last_error_code", "HTTP_503");
    }

    // ── fixtures ──────────────────────────────────────────────────────────────

    private UUID ownedFinding(String assetName) {
        UUID asset = asset(assetName);
        UUID host = inventory.subjectForAsset(asset).orElseThrow();
        assignments.assign(host, "HOST", payments, "owner of the host", null, "key-" + UUID.randomUUID(), "admin", null);
        UUID finding = finding(asset, vulnerability("MAL-2026-" + suffix()));
        jdbc.update("UPDATE findings SET ownership_subject_id = ? WHERE id = ?", host, finding);
        return finding;
    }

    private Map<String, Object> row(UUID finding) {
        return jdbc.queryForMap("SELECT status, outcome_reason, owner_team_id, attempt_count, provider_message_id, "
                + "last_error_code FROM finding_owner_notification WHERE finding_id = ?", finding);
    }

    private String event(UUID finding) {
        return jdbc.queryForObject("SELECT event_type FROM finding_events WHERE finding_id = ? "
                + "AND event_type LIKE 'OWNER_%NOTIFIED' ORDER BY created_at DESC LIMIT 1", String.class, finding);
    }

    private UUID asset(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) "
                + "VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')", id, id.toString(), name);
        return id;
    }

    private UUID vulnerability(String externalId) {
        UUID id = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'ADVISORY', 'Owner notification fixture', 'CRITICAL', false, now(), now())""", id, externalId));
        enter();
        return id;
    }

    private UUID finding(UUID asset, UUID vulnerability) {
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, original_filename, status, uploaded_at) "
                + "VALUES (?, ?, 'CYCLONEDX', 'bom.json', 'SUCCESS', now())", upload, asset);
        UUID component = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO inventory_components (id, component_status, ecosystem, ingested_at, last_observed_at,
                    package_name, purl, version, asset_id, sbom_upload_id)
                VALUES (?, 'ACTIVE', 'pypi', now(), now(), 'litellm', 'pkg:pypi/litellm@1.82.7', '1.82.7', ?, ?)""",
                component, asset, upload);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                    risk_score, confidence_score, status, finding_kind, vulnerability_id, asset_id, component_id,
                    first_observed_at)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'advisory-pkg-indexed-exact', 10, 0.6, 'OPEN', 'VULNERABILITY',
                    ?, ?, ?, now())""", id, tenant.getId(), "N-" + id.toString().substring(0, 8), vulnerability, asset,
                component);
        return id;
    }

    private static String suffix() {
        return String.valueOf(1000 + (int) (Math.random() * 8999)) + UUID.randomUUID().toString().substring(0, 4);
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
