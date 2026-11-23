package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.asTenantAnalyst;
import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static com.prototype.vulnwatch.support.AuthRequest.authedPut;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.dto.CampaignDtos.OwnerAtAdd;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.CampaignLedger;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The workflow API (single and bulk) carries the exception type and decision state (Ownership Release 3, B3), through
 * the real filter chain and PostgreSQL. A false positive is the finding's {@code exception_type}; its SUPPRESSED event
 * snapshots the owner at decision, and a later owner change moves the current owner but not the snapshot.
 */
@PostgresControllerIntegrationTest
class FindingExceptionWorkflowControllerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_exception_workflow_controller");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mvc;
    @Autowired private TenantService tenantService;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private TeamNamespaceService teams;
    @Autowired private CampaignLedger ledger;
    @Autowired private VulnerabilityRepository vulnerabilities;

    private Tenant tenant;
    private UUID payments;
    private UUID identity;

    @BeforeEach
    void setUp() {
        tenant = tenantService.getDefaultTenant();
        keys.provision(tenant.getId());
        enter();
        payments = teams.createTeam("Payments-" + suffix(), null, null, "admin").id();
        identity = teams.createTeam("Identity-" + suffix(), null, null, "admin").id();
    }

    @AfterEach
    void clear() {
        enter();
        jdbc.update("DELETE FROM finding_exception_policy");
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void underInvestigationSetsDecisionStateAndKeepsStatusOpen() throws Exception {
        UUID finding = finding(null);

        put(finding, "{\"decisionState\":\"UNDER_INVESTIGATION\",\"actor\":\"analyst\"}").andExpect(status().isOk())
                .andExpect(jsonPath("$.decisionState").value("UNDER_INVESTIGATION"))
                .andExpect(jsonPath("$.status").value("OPEN"));

        enter();
        assertThat(jdbc.queryForMap("SELECT status, decision_state FROM findings WHERE id = ?", finding))
                .containsEntry("status", "OPEN").containsEntry("decision_state", "UNDER_INVESTIGATION");
    }

    @Test
    void falsePositiveStoresTypeAndKeepsTheReasonVerbatim() throws Exception {
        UUID finding = finding(null);

        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"FALSE_POSITIVE\",\"suppressionReason\":\"Scanner misread\","
                + "\"actor\":\"analyst\"}").andExpect(status().isOk());

        enter();
        assertThat(jdbc.queryForMap("SELECT status, exception_type, suppression_reason FROM findings WHERE id = ?", finding))
                .containsEntry("status", "SUPPRESSED").containsEntry("exception_type", "FALSE_POSITIVE")
                .containsEntry("suppression_reason", "Scanner misread");
        assertThat(jdbc.queryForObject("SELECT exception_type FROM finding_events WHERE finding_id = ? AND event_type = 'SUPPRESSED'",
                String.class, finding)).isEqualTo("FALSE_POSITIVE");
    }

    @Test
    void acceptedRiskRequiresExpiryAndControl() throws Exception {
        UUID finding = finding(null);
        String until = Instant.now().plus(30, ChronoUnit.DAYS).toString();

        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"ACCEPTED_RISK\",\"suppressionReason\":\"r\",\"suppressedUntil\":\""
                + until + "\"}").andExpect(status().isBadRequest());
        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"ACCEPTED_RISK\",\"suppressionReason\":\"r\","
                + "\"compensatingControl\":\"WAF rule\"}").andExpect(status().isBadRequest());
        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"ACCEPTED_RISK\",\"suppressionReason\":\"r\",\"suppressedUntil\":\""
                + until + "\",\"compensatingControl\":\"WAF rule\"}").andExpect(status().isOk());

        enter();
        assertThat(jdbc.queryForObject("SELECT exception_type FROM findings WHERE id = ?", String.class, finding))
                .isEqualTo("ACCEPTED_RISK");
    }

    @Test
    void bulkPathAppliesTheSameRulesPerFinding() throws Exception {
        UUID a = finding(null);
        UUID b = finding(null);
        String ids = "\"findingIds\":[\"" + a + "\",\"" + b + "\"]";

        mvc.perform(authedPost("/api/findings/bulk-workflow").contentType(MediaType.APPLICATION_JSON)
                        .content("{" + ids + ",\"workflowStatus\":\"SUPPRESSED\",\"exceptionType\":\"ACCEPTED_RISK\","
                                + "\"suppressionReason\":\"r\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(authedPost("/api/findings/bulk-workflow").contentType(MediaType.APPLICATION_JSON)
                        .content("{" + ids + ",\"workflowStatus\":\"SUPPRESSED\",\"exceptionType\":\"FALSE_POSITIVE\","
                                + "\"suppressionReason\":\"dup\"}"))
                .andExpect(status().isOk());

        enter();
        assertThat(jdbc.queryForList("SELECT exception_type FROM findings WHERE id IN (?, ?)", String.class, a, b))
                .containsExactly("FALSE_POSITIVE", "FALSE_POSITIVE");
    }

    @Test
    void suppressionEventRecordsOwnerSnapshotWhenCanonical() throws Exception {
        authority("CORE", "CANONICAL");
        UUID finding = finding(payments);

        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"FALSE_POSITIVE\",\"suppressionReason\":\"x\"}")
                .andExpect(status().isOk());

        enter();
        Map<String, Object> event = suppressedEvent(finding);
        assertThat(event).containsEntry("owner_team_id", payments);
        assertThat(event.get("ownership_assignment_id")).isNotNull();
    }

    @Test
    void ownerChangeAfterFalsePositiveKeepsExceptionAndSnapshot() throws Exception {
        authority("CORE", "CANONICAL");
        UUID finding = finding(payments);
        String until = Instant.now().plus(30, ChronoUnit.DAYS).truncatedTo(ChronoUnit.MILLIS).toString();
        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"FALSE_POSITIVE\",\"suppressionReason\":\"x\","
                + "\"suppressedUntil\":\"" + until + "\"}").andExpect(status().isOk());
        enter();
        Map<String, Object> before = jdbc.queryForMap("SELECT exception_type, suppressed_until FROM findings WHERE id = ?", finding);
        UUID assignmentAtDecision = (UUID) suppressedEvent(finding).get("ownership_assignment_id");

        // Review Focus 4: Identity now holds a winning manual claim on the finding's subject.
        UUID subject = jdbc.queryForObject("SELECT ownership_subject_id FROM findings WHERE id = ?", UUID.class, finding);
        claims.recordClaim(new ClaimRequest(subject, identity, null, "MANUAL", "MANUAL", null, "manual:" + subject, "v1",
                "manual", Instant.now(), null, null, "Moved to Identity", "admin"));

        enter();
        assertThat(jdbc.queryForMap("SELECT exception_type, suppressed_until FROM findings WHERE id = ?", finding)).isEqualTo(before);
        OwnerAtAdd current = ledger.ownerNow(finding);
        assertThat(current.teamId()).isEqualTo(identity);
        Map<String, Object> event = suppressedEvent(finding);
        assertThat(event).containsEntry("owner_team_id", payments).containsEntry("ownership_assignment_id", assignmentAtDecision);
    }

    @Test
    void suppressionEventRecordsNullOwnerWhenLegacy() throws Exception {
        UUID finding = finding(payments);

        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"FALSE_POSITIVE\",\"suppressionReason\":\"x\"}")
                .andExpect(status().isOk());

        enter();
        assertThat(suppressedEvent(finding)).containsEntry("owner_team_id", null).containsEntry("ownership_assignment_id", null);
    }

    @Test
    void analystDeniedWhenPolicyRequiresRequest() throws Exception {
        UUID finding = finding(null);
        jdbc.update("INSERT INTO finding_exception_policy (tenant_id, finding_kind, severity, max_days, request_required)"
                + " VALUES (?, 'VULNERABILITY', 'HIGH', 30, true)", tenant.getId());

        mvc.perform(asTenantAnalyst(authedPut("/api/findings/{id}/workflow", finding)).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"SUPPRESSED\",\"exceptionType\":\"FALSE_POSITIVE\",\"suppressionReason\":\"x\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("EXCEPTION_REQUEST_REQUIRED"));

        enter();
        assertThat(jdbc.queryForObject("SELECT status FROM findings WHERE id = ?", String.class, finding)).isEqualTo("OPEN");
    }

    @Test
    void acceptedRiskStoresControlAndReasonEditKeepsItAndReopenClearsIt() throws Exception {
        UUID finding = finding(null);
        String until = Instant.now().plus(30, ChronoUnit.DAYS).toString();
        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"ACCEPTED_RISK\",\"suppressionReason\":\"r\","
                + "\"suppressedUntil\":\"" + until + "\",\"compensatingControl\":\"WAF rule 42\"}").andExpect(status().isOk())
                // The response is the finding mapping: the type and decision state, never the control text.
                .andExpect(jsonPath("$.status").value("SUPPRESSED"))
                .andExpect(jsonPath("$.exceptionType").value("ACCEPTED_RISK"))
                .andExpect(jsonPath("$.compensatingControl").doesNotExist());
        enter();
        assertThat(jdbc.queryForObject("SELECT compensating_control FROM findings WHERE id = ?", String.class, finding))
                .isEqualTo("WAF rule 42");
        mvc.perform(authedGet("/api/findings/{id}", finding)).andExpect(status().isOk())
                .andExpect(jsonPath("$.exceptionType").value("ACCEPTED_RISK"))
                .andExpect(jsonPath("$.compensatingControl").doesNotExist());
        // The control is readable only through the role-gated exception summary.
        mvc.perform(authedGet("/api/findings/{id}/exception", finding)).andExpect(status().isOk())
                .andExpect(jsonPath("$.exceptionState").value("ACTIVE"))
                .andExpect(jsonPath("$.compensatingControl").value("WAF rule 42"));

        // A reason edit that resends the expiry but not the control passes the check and keeps the stored control.
        put(finding, "{\"suppressionReason\":\"edited\",\"suppressedUntil\":\"" + until + "\"}").andExpect(status().isOk());
        enter();
        assertThat(jdbc.queryForMap("SELECT suppression_reason, exception_type, compensating_control FROM findings WHERE id = ?", finding))
                .containsEntry("suppression_reason", "edited").containsEntry("exception_type", "ACCEPTED_RISK")
                .containsEntry("compensating_control", "WAF rule 42");

        put(finding, "{\"status\":\"OPEN\"}").andExpect(status().isOk());
        enter();
        assertThat(jdbc.queryForMap("SELECT status, exception_type, compensating_control FROM findings WHERE id = ?", finding))
                .containsEntry("status", "OPEN").containsEntry("exception_type", null).containsEntry("compensating_control", null);
    }

    @Test
    void nonAcceptedRiskStoresNoControl() throws Exception {
        UUID finding = finding(null);
        put(finding, "{\"status\":\"SUPPRESSED\",\"exceptionType\":\"FALSE_POSITIVE\",\"suppressionReason\":\"x\","
                + "\"compensatingControl\":\"ignored\"}").andExpect(status().isOk());
        enter();
        assertThat(jdbc.queryForObject("SELECT compensating_control FROM findings WHERE id = ?", String.class, finding)).isNull();
    }

    @Test
    void unknownFindingIsNotFound() throws Exception {
        put(UUID.randomUUID(), "{\"decisionState\":\"UNDER_INVESTIGATION\"}").andExpect(status().isNotFound());
    }

    private org.springframework.test.web.servlet.ResultActions put(UUID finding, String body) throws Exception {
        return mvc.perform(authedPut("/api/findings/{id}/workflow", finding).contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private Map<String, Object> suppressedEvent(UUID finding) {
        return jdbc.queryForMap("SELECT exception_type, owner_team_id, ownership_assignment_id FROM finding_events"
                + " WHERE finding_id = ? AND event_type = 'SUPPRESSED'", finding);
    }

    /** An OPEN VULNERABILITY finding; when {@code ownerTeam} is set its asset subject is claimed by that team. */
    private UUID finding(UUID ownerTeam) {
        enter();
        UUID asset = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                asset, "host-" + asset, "host-" + asset.toString().substring(0, 6));
        UUID subject = inventory.subjectForAsset(asset).orElseThrow();
        if (ownerTeam != null) {
            claims.recordClaim(new ClaimRequest(subject, ownerTeam, null, "SERVICENOW", "SERVICENOW", null,
                    "servicenow:cmdb_ci:" + asset + ":support_group", "v1", "servicenow-cmdb-1", Instant.now(), null, null, null, "test"));
        }
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId("CVE-2099-" + suffix());
        vulnerability.setSource(VulnerabilitySource.NVD);
        vulnerability.setTitle("Workflow test CVE");
        vulnerability.setDescriptionSnippet("Workflow test");
        vulnerability.setSeverity("HIGH");
        vulnerability.setCvssScore(8.5);
        vulnerability.setPublishedAt(Instant.now());
        vulnerability.setLastModifiedAt(Instant.now());
        UUID vulnerabilityId = vulnerabilities.save(vulnerability).getId();
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?)""",
                id, tenant.getId(), "W-" + id.toString().substring(0, 8), asset, subject, vulnerabilityId);
        return id;
    }

    private void authority(String domain, String state) {
        boolean canonical = "CANONICAL".equals(state);
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, ?, CASE WHEN ? THEN now() END, 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state, accepted_by = EXCLUDED.accepted_by,
                       accepted_at = EXCLUDED.accepted_at""", tenant.getId(), domain, state, canonical ? "test" : null, canonical));
        enter();
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 6);
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
