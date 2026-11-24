package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.CveNotificationService.NotificationExport;
import com.prototype.vulnwatch.service.CveNotificationService.NotificationPreview;
import com.prototype.vulnwatch.service.CveNotificationService.NotificationRecipient;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import com.prototype.vulnwatch.controller.CveDetailController;
import org.springframework.web.server.ResponseStatusException;

/** Real-PostgreSQL proof for server-side CVE notification preview and export (Release 3 C3, MVP §10.2, §10.4, §11 test 12). */
@PostgresIntegrationTest
class CveNotificationPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("cve_notification");
    private static final String PAYMENTS_EMAIL = "payments-oncall@example.test";

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.campaigns", () -> "*");
    }

    @Autowired private CveNotificationService notifications;
    @Autowired private TeamNamespaceService teams;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private CveWorkflowFacade workflow;

    private Tenant tenant;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        tenant = newTenant();
        authority(tenant, "CORE", "CANONICAL");
        enter(tenant);
        // The governed export checks the caller's role itself (Release 3 F5), as the controller does.
        analyst();
        vulnerability = vulnerability();
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void previewExcludesUnownedAndConflict() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID closedOnly = teams.createTeam("Closed Only", null, null, "admin").id();
        UUID one = teams.createTeam("One", null, null, "admin").id();
        UUID two = teams.createTeam("Two", null, null, "admin").id();
        UUID owned = host("pay-1");
        own(owned, payments);
        finding(owned, "OPEN");
        UUID resolved = host("closed-1");
        own(resolved, closedOnly);
        finding(resolved, "RESOLVED");
        UUID conflicted = host("conflict-1");
        claim(conflicted, one, "cmdb:one");
        claim(conflicted, two, "cmdb:two");
        finding(conflicted, "OPEN");
        UUID unowned = host("unowned-1");
        finding(unowned, "OPEN");

        NotificationPreview preview = notifications.preview(tenant, vulnerability.getExternalId());

        assertThat(preview.recipients()).extracting(NotificationRecipient::teamId).containsExactly(payments);
        NotificationRecipient recipient = preview.recipients().get(0);
        assertThat(recipient.teamName()).isEqualTo("Payments");
        assertThat(recipient.assets()).isEqualTo(1);
        assertThat(recipient.openFindings()).isEqualTo(1);
        assertThat(preview.excludedUnowned()).isEqualTo(1);
        assertThat(preview.excludedConflict()).isEqualTo(1);
        assertThat(preview.previewHash()).hasSize(64);
    }

    @Test
    void teamWithoutChannelListed() {
        keys.provision(tenant.getId());
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        teams.setNotificationEmail(payments, PAYMENTS_EMAIL, teams.team(payments).orElseThrow().version(), "admin");
        UUID platform = teams.createTeam("Platform", null, null, "admin").id();
        ownedFinding("pay-1", payments);
        ownedFinding("plat-1", platform);

        NotificationPreview preview = notifications.preview(tenant, vulnerability.getExternalId());

        Map<UUID, NotificationRecipient> byTeam = byTeam(preview);
        assertThat(byTeam.get(payments).channel()).as("presence only; the address is write-only").isEqualTo("EMAIL");
        assertThat(byTeam.get(platform).channel()).isNull();
        assertThat(preview.teamsWithoutChannel()).containsExactly(platform);
    }

    @Test
    void exportWithStaleHashIs409() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        ownedFinding("pay-1", payments);
        investigation("OPEN");
        String hash = notifications.preview(tenant, vulnerability.getExternalId()).previewHash();
        ownedFinding("pay-2", payments);

        assertThatThrownBy(() -> notifications.export(tenant, vulnerability.getExternalId(), hash))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> {
                    assertThat(ex.getStatusCode().value()).isEqualTo(409);
                    assertThat(ex.getReason()).contains("NOTIFICATION_PREVIEW_CHANGED");
                });
        assertThat(evidenceCount()).isZero();
        assertThat(auditCount()).isZero();
    }

    @Test
    void exportWritesEvidencePerTeamAndAudit() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID platform = teams.createTeam("Platform", null, null, "admin").id();
        ownedFinding("pay-1", payments);
        ownedFinding("pay-2", payments);
        ownedFinding("plat-1", platform);
        long investigationId = investigation("IN_PROGRESS");
        String hash = notifications.preview(tenant, vulnerability.getExternalId()).previewHash();

        NotificationExport export = notifications.export(tenant, vulnerability.getExternalId(), hash);

        assertThat(export.fileName()).isEqualTo(vulnerability.getExternalId() + "-notification-drafts.txt");
        assertThat(export.contentType()).isEqualTo("text/plain");
        assertThat(export.body()).contains("Group: Payments\nSubject: ", "Group: Platform\nSubject: ", "\n\n---\n\n", "pay-1", "pay-2", "plat-1",
                vulnerability.getExternalId());
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT id, investigation_id, cve_external_id, action_type, team_id, cardinality(assignment_ids) AS assignments, finding_count, payload_hash
                  FROM investigation_action_evidence ORDER BY finding_count DESC""");
        assertThat(rows).hasSize(2);
        assertThat(rows).allSatisfy(r -> {
            assertThat(r.get("investigation_id")).isEqualTo(investigationId);
            assertThat(r.get("cve_external_id")).isEqualTo(vulnerability.getExternalId());
            assertThat(r.get("action_type")).isEqualTo("NOTIFY_EXPORT");
            assertThat(((Number) r.get("assignments")).intValue()).isPositive();
            assertThat((String) r.get("payload_hash")).hasSize(64);
        });
        assertThat(rows.get(0).get("team_id")).isEqualTo(payments);
        assertThat(rows.get(0).get("finding_count")).isEqualTo(2);
        List<UUID> paymentsAssignments = jdbc.queryForList("""
                SELECT a.id FROM ownership_assignment a JOIN assets s ON s.ownership_subject_id = a.subject_id
                 WHERE a.team_id = ? AND s.name IN ('pay-1', 'pay-2') ORDER BY a.id::text""", UUID.class, payments);
        assertThat(jdbc.queryForList("SELECT unnest(assignment_ids) FROM investigation_action_evidence WHERE team_id = ?", UUID.class, payments))
                .as("the origin assignments of the team's findings, sorted").hasSize(2).containsExactlyElementsOf(paymentsAssignments);
        assertThat(rows.get(1).get("team_id")).isEqualTo(platform);
        assertThat(rows).extracting(r -> r.get("id")).contains(export.evidenceId());
        assertThat(auditCount()).isEqualTo(1);
        String details = jdbc.queryForObject("SELECT details_json::text FROM audit_events WHERE action = 'cve_detail.notifications.exported'", String.class);
        assertThat(details).contains(payments.toString(), platform.toString(), hash);
    }

    @Test
    void auditHoldsNoRecipientAddress() {
        keys.provision(tenant.getId());
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        teams.setNotificationEmail(payments, PAYMENTS_EMAIL, teams.team(payments).orElseThrow().version(), "admin");
        ownedFinding("pay-1", payments);
        investigation("OPEN");
        NotificationPreview preview = notifications.preview(tenant, vulnerability.getExternalId());

        NotificationExport export = notifications.export(tenant, vulnerability.getExternalId(), preview.previewHash());

        assertThat(preview.toString()).doesNotContain(PAYMENTS_EMAIL);
        assertThat(export.body()).doesNotContain(PAYMENTS_EMAIL);
        String audit = jdbc.queryForObject("SELECT string_agg(details_json::text, ' ') FROM audit_events WHERE action LIKE 'cve_detail.notifications.%'", String.class);
        assertThat(audit).isNotBlank().doesNotContain(PAYMENTS_EMAIL).doesNotContain("@");
        String evidence = jdbc.queryForObject("SELECT string_agg(row_to_json(e)::text, ' ') FROM investigation_action_evidence e", String.class);
        assertThat(evidence).isNotBlank().doesNotContain(PAYMENTS_EMAIL).doesNotContain("@");
    }

    @Test
    void otherTenantTeamNotInPreview() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        ownedFinding("pay-1", payments);
        Tenant elsewhere = newTenant();
        authority(elsewhere, "CORE", "CANONICAL");
        enter(elsewhere);
        UUID foreignTeam = teams.createTeam("Foreign", null, null, "admin").id();
        ownedFinding("foreign-1", foreignTeam);
        enter(tenant);

        NotificationPreview preview = notifications.preview(tenant, vulnerability.getExternalId());

        assertThat(preview.recipients()).extracting(NotificationRecipient::teamId).containsExactly(payments);
        assertThatThrownBy(() -> notifications.preview(elsewhere, vulnerability.getExternalId()))
                .as("a tenant that is not the current context is 404")
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(404));
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", elsewhere.getId()));
    }

    @Test
    void evidenceIsAppendOnly() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        ownedFinding("pay-1", payments);
        investigation("OPEN");
        notifications.export(tenant, vulnerability.getExternalId(), notifications.preview(tenant, vulnerability.getExternalId()).previewHash());

        assertThatThrownBy(() -> jdbc.update("UPDATE investigation_action_evidence SET finding_count = 99"))
                .rootCause().hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.update("DELETE FROM investigation_action_evidence"))
                .rootCause().hasMessageContaining("append-only");
        assertThat(evidenceCount()).isEqualTo(1);
    }

    @Test
    void exportWithoutOpenInvestigationIs409() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        ownedFinding("pay-1", payments);
        investigation("CLOSED");
        String hash = notifications.preview(tenant, vulnerability.getExternalId()).previewHash();

        assertThatThrownBy(() -> notifications.export(tenant, vulnerability.getExternalId(), hash))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> {
                    assertThat(ex.getStatusCode().value()).isEqualTo(409);
                    assertThat(ex.getReason()).contains("INVESTIGATION_REQUIRED");
                });
        assertThat(evidenceCount()).isZero();
    }

    @Test
    void exportEscapesFormulaValues() {
        UUID formula = teams.createTeam("=HYPERLINK(evil)", null, null, "admin").id();
        ownedFinding("@asset-at", formula);
        investigation("OPEN");

        NotificationExport export = notifications.export(tenant, vulnerability.getExternalId(),
                notifications.preview(tenant, vulnerability.getExternalId()).previewHash());

        assertThat(export.body()).contains("Group: '=HYPERLINK(evil)", "'@asset-at").doesNotContain("\n=HYPERLINK", " =HYPERLINK");
    }

    @Test
    void componentOnlyFindingIsCountedAndNamed() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID subject = host("comp-host");
        own(subject, payments);
        UUID asset = jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
        UUID component = component(asset);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, component_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?)""",
                id, tenant.getId(), "N-" + id.toString().substring(0, 8), component, subject, vulnerability.getId());
        investigation("OPEN");

        NotificationPreview preview = notifications.preview(tenant, vulnerability.getExternalId());

        assertThat(preview.recipients()).singleElement().satisfies(r -> {
            assertThat(r.teamId()).isEqualTo(payments);
            assertThat(r.openFindings()).as("a finding with only a component is not dropped").isEqualTo(1);
            assertThat(r.assets()).isEqualTo(1);
        });
        assertThat(notifications.export(tenant, vulnerability.getExternalId(), preview.previewHash()).body()).contains("comp-host");
    }

    @Test
    void exportWithSameCountsButDifferentFindingsIs409() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID subject = host("pay-1");
        own(subject, payments);
        finding(subject, "OPEN");
        investigation("OPEN");
        String hash = notifications.preview(tenant, vulnerability.getExternalId()).previewHash();
        jdbc.update("UPDATE findings SET status = 'RESOLVED'");
        finding(subject, "OPEN");

        assertThatThrownBy(() -> notifications.export(tenant, vulnerability.getExternalId(), hash))
                .as("same team, assets, count and assignment, but not the previewed finding")
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> {
                    assertThat(ex.getStatusCode().value()).isEqualTo(409);
                    assertThat(ex.getReason()).contains("NOTIFICATION_PREVIEW_CHANGED");
                });
    }

    @Test
    void lineBreaksInNamesCannotStartFormulaLinesOrForgeBlocks() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        ownedFinding("web\n=HYPERLINK(evil)\r\n---\n\nGroup: Forged\tx\u0085=nel", payments);
        investigation("OPEN");

        String body = notifications.export(tenant, vulnerability.getExternalId(),
                notifications.preview(tenant, vulnerability.getExternalId()).previewHash()).body();

        assertThat(body.lines()).noneMatch(line -> line.startsWith("=") || line.startsWith("+") || line.startsWith("@"));
        assertThat(body.lines().filter(line -> line.startsWith("Group: "))).containsExactly("Group: Payments");
        assertThat(body).doesNotContain("\r", "\t", "\u0085").contains("web =HYPERLINK(evil)");
    }

    @Test
    void assetsSharingANameAreListedPerAsset() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        ownedFinding("same-name", payments);
        ownedFinding("same-name", payments);
        investigation("OPEN");

        String body = notifications.export(tenant, vulnerability.getExternalId(),
                notifications.preview(tenant, vulnerability.getExternalId()).previewHash()).body();

        assertThat(body.lines().filter("same-name"::equals)).hasSize(2);
        assertThat(body).doesNotContain("more)");
    }

    @Test
    void legacyDomainIs409() {
        authority(tenant, "CORE", "LEGACY");

        assertThatThrownBy(() -> notifications.preview(tenant, vulnerability.getExternalId()))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> {
                    assertThat(ex.getStatusCode().value()).isEqualTo(409);
                    assertThat(ex.getReason()).contains("OWNERSHIP_NOT_CANONICAL");
                });
        assertThatThrownBy(() -> notifications.preview(tenant, "CVE-2099-NOSUCH"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(404));
    }

    @Test
    void orgCveSuppressWritesExceptionEvidence() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        ownedFinding("pay-1", payments);
        ownedFinding("pay-2", payments);
        long investigationId = investigation("IN_PROGRESS");
        analyst();

        workflow.suppressCve(vulnerability.getExternalId(), suppress("RISK_ACCEPTED", "WAF rule 42 blocks the vector", 30));

        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT investigation_id, cve_external_id, action_type, team_id, cardinality(assignment_ids) AS assignments, finding_count, payload_hash, actor
                  FROM investigation_action_evidence""");
        assertThat(rows).singleElement().satisfies(r -> {
            assertThat(r.get("investigation_id")).isEqualTo(investigationId);
            assertThat(r.get("cve_external_id")).isEqualTo(vulnerability.getExternalId());
            assertThat(r.get("action_type")).isEqualTo("EXCEPTION");
            assertThat(r.get("team_id")).as("an org-wide suppress is not a team action").isNull();
            assertThat(((Number) r.get("assignments")).intValue()).isZero();
            assertThat(r.get("finding_count")).as("the suppressed findings").isEqualTo(2);
            assertThat((String) r.get("payload_hash")).hasSize(64);
            assertThat(r.get("actor")).isEqualTo("analyst-1");
        });
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings WHERE status = 'SUPPRESSED'", Integer.class)).isEqualTo(2);
        String evidence = jdbc.queryForObject("SELECT string_agg(row_to_json(e)::text, ' ') FROM investigation_action_evidence e", String.class);
        assertThat(evidence).doesNotContain("WAF rule");

        workflow.suppressCve(vulnerability.getExternalId(), suppress("RISK_ACCEPTED", "Different words, same decision", 30));
        assertThat(jdbc.queryForList("SELECT DISTINCT payload_hash FROM investigation_action_evidence", String.class))
                .as("the hash covers CVE, reason code, duration and finding IDs, never the justification").hasSize(1);
        workflow.suppressCve(vulnerability.getExternalId(), suppress("RISK_ACCEPTED", "Longer window", 90));
        assertThat(jdbc.queryForList("SELECT DISTINCT payload_hash FROM investigation_action_evidence", String.class)).hasSize(2);
    }

    @Test
    void orgCveSuppressWithoutOpenInvestigationWritesNoEvidence() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        ownedFinding("pay-1", payments);
        investigation("CLOSED");
        analyst();

        var response = workflow.suppressCve(vulnerability.getExternalId(), suppress("RISK_ACCEPTED", "Accepted by the CISO", 30));

        assertThat(response.getBody().suppressed).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings WHERE status = 'SUPPRESSED'", Integer.class)).isEqualTo(1);
        assertThat(evidenceCount()).as("evidence needs an open investigation; the suppress itself is unchanged").isZero();
    }

    private void analyst() {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("analyst-1", "n/a",
                List.of(new SimpleGrantedAuthority("ROLE_SECURITY_ANALYST"))));
    }

    private static CveDetailController.SuppressRequest suppress(String reason, String justification, Integer days) {
        CveDetailController.SuppressRequest request = new CveDetailController.SuppressRequest();
        request.reason = reason;
        request.justification = justification;
        request.duration = days;
        return request;
    }

    private Map<UUID, NotificationRecipient> byTeam(NotificationPreview preview) {
        return preview.recipients().stream().collect(java.util.stream.Collectors.toMap(NotificationRecipient::teamId, r -> r));
    }

    private int evidenceCount() {
        return jdbc.queryForObject("SELECT count(*) FROM investigation_action_evidence", Integer.class);
    }

    private int auditCount() {
        return jdbc.queryForObject("SELECT count(*) FROM audit_events WHERE action = 'cve_detail.notifications.exported'", Integer.class);
    }

    private long investigation(String status) {
        return jdbc.queryForObject("""
                INSERT INTO investigations (status, created_at, updated_at, vulnerability_id, created_by)
                VALUES (?, now(), now(), ?, 'analyst') RETURNING id""", Long.class, status, vulnerability.getId());
    }

    private void ownedFinding(String hostName, UUID team) {
        UUID subject = host(hostName);
        own(subject, team);
        finding(subject, "OPEN");
    }

    private void own(UUID subject, UUID team) {
        claim(subject, team, "cmdb:" + subject);
    }

    private void claim(UUID subject, UUID team, String ref) {
        claims.recordClaim(new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, ref, "v1", "sn",
                Instant.now(), null, null, null, "sn"));
    }

    private UUID host(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, id.toString(), name);
        return inventory.subjectForAsset(id).orElseThrow();
    }

    private UUID component(UUID asset) {
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, status, original_filename, uploaded_at) VALUES (?, ?, 'CYCLONEDX', 'SUCCESS', 'b.json', now())",
                upload, asset);
        UUID component = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO inventory_components (id, component_status, ecosystem, ingested_at, last_observed_at, package_name, purl, version, asset_id, sbom_upload_id)
                VALUES (?, 'ACTIVE', 'npm', now(), now(), 'pkg', 'pkg:npm/pkg@1.0.0', '1.0.0', ?, ?)""", component, asset, upload);
        return component;
    }

    private void finding(UUID subject, String status) {
        UUID asset = jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, ?, 'VULNERABILITY', ?, ?, ?)""",
                id, TenantContext.getCurrentTenantId(), "N-" + id.toString().substring(0, 8), status, asset, subject, vulnerability.getId());
    }

    private Tenant newTenant() {
        String slug = "ntf-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        return tenantService.resolveTenantUuid(created.getId());
    }

    private Vulnerability vulnerability() {
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Notification test CVE");
        v.setDescriptionSnippet("test");
        v.setSeverity("HIGH");
        v.setCvssScore(8.5);
        v.setPublishedAt(Instant.now());
        v.setLastModifiedAt(Instant.now());
        return vulnerabilities.save(v);
    }

    private void authority(Tenant in, String domain, String state) {
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", in.getId(), domain, state));
    }

    private void enter(Tenant in) {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(in.getId());
        TenantContext.setCurrentSchemaName(in.getSchemaName());
    }
}
