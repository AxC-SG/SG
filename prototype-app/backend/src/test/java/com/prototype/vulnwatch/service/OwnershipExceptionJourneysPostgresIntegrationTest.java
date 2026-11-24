package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.InvestigationService.SubmitInvestigationRequest;
import com.prototype.vulnwatch.service.ownership.FindingSubjectAdapterRegistry;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.ManualAssignmentService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipMaintenanceJob;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Ownership Release 3 F7, MVP section 17.3 journeys that no earlier task proved end to end:
 * journey 16 (a suppression expires after the owner changed: the finding reopens under the CURRENT owner while the
 * owner-at-decision snapshot keeps the old team) and journey 20 (a CVE across several teams: each finding keeps the owner
 * of its canonical subject, and the investigation lead and coordinating team never overwrite it).
 */
@PostgresIntegrationTest
class OwnershipExceptionJourneysPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_exception_journeys");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private FindingSubjectAdapterRegistry findingSubjects;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private ManualAssignmentService assignments;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private CanonicalSuppressionMutationService mutations;
    @Autowired private FindingWorkflowService workflow;
    @Autowired private FindingRepository findings;
    @Autowired private InvestigationService investigations;
    @Autowired private OwnershipMaintenanceJob maintenance;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID platform;
    private UUID vulnerability;
    private String cve;

    @BeforeEach
    void setUp() {
        String slug = "jrn-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')""", tenant.getId()));
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        platform = teams.createTeam("Platform", null, null, "admin").id();
        vulnerability = UUID.randomUUID();
        cve = "CVE-2026-" + (10000 + (int) (Math.random() * 89999));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Journey fixture', 'HIGH', false, now(), now())""", vulnerability, cve));
        enter();
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("admin", "n/a",
                List.of(new SimpleGrantedAuthority("ROLE_TENANT_ADMIN"))));
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    /** Journey 16 (and 17): the owner changes while the finding is suppressed; expiry reopens it under the current owner. */
    @Test
    void journey16_expiredSuppressionReopensUnderTheCurrentOwnerAndKeepsTheDecisionSnapshot() {
        UUID asset = ownedHost(payments);
        UUID finding = finding(asset);
        Finding row = findings.findById(finding).orElseThrow();
        mutations.suppress(row, FindingExceptionType.FALSE_POSITIVE, "not reachable", null, null, null, SuppressionMutationSource.DIRECT_TENANT_ADMIN, "analyst");
        findings.save(row);
        assertThat(jdbc.queryForObject("SELECT owner_team_id FROM finding_events WHERE finding_id = ? AND event_type = 'SUPPRESSED'", UUID.class, finding))
                .as("owner at decision").isEqualTo(payments);

        // The owner changes while the finding is suppressed: the exception state does not move, the effective owner does.
        UUID subject = jdbc.queryForObject("SELECT ownership_subject_id FROM findings WHERE id = ?", UUID.class, finding);
        assignments.assign(subject, "HOST", platform, "reorganised", null, "journey16-" + UUID.randomUUID(), "admin", null);
        maintenance.runForTenant(tenant);
        enter();
        assertThat(jdbc.queryForObject("SELECT status FROM findings WHERE id = ?", String.class, finding)).isEqualTo("SUPPRESSED");
        assertThat(jdbc.queryForObject("SELECT exception_type FROM findings WHERE id = ?", String.class, finding)).isEqualTo("FALSE_POSITIVE");

        // The suppression expires; the 15-minute job reopens it.
        jdbc.update("UPDATE findings SET suppressed_until = now() - interval '1 minute' WHERE id = ?", finding);
        workflow.reopenExpiredSuppressions();
        enter();

        assertThat(jdbc.queryForObject("SELECT status FROM findings WHERE id = ?", String.class, finding)).isEqualTo("OPEN");
        assertThat(jdbc.queryForObject("SELECT exception_type FROM findings WHERE id = ?", String.class, finding)).as("type never outlives SUPPRESSED").isNull();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM finding_events WHERE finding_id = ? AND event_type = 'SUPPRESSION_EXPIRED'", Integer.class, finding)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT owner_team_id FROM ownership_effective_assignment WHERE subject_id = ?", UUID.class, subject))
                .as("the reopened finding reads the current owner").isEqualTo(platform);
        assertThat(jdbc.queryForObject("SELECT owner_team_id FROM finding_events WHERE finding_id = ? AND event_type = 'SUPPRESSED'", UUID.class, finding))
                .as("owner at decision is immutable").isEqualTo(payments);
    }

    /** Journey 20: findings of one CVE keep the owner of their own canonical subject; lead and coordinator never overwrite it. */
    @Test
    void journey20_cveFindingsKeepTheirCanonicalOwnerWhenALeadAndCoordinatorAreNamed() {
        UUID paymentsAsset = ownedHost(payments);
        UUID platformAsset = ownedHost(platform);
        UUID unownedAsset = host();
        UUID f1 = finding(paymentsAsset);
        UUID f2 = finding(platformAsset);
        UUID f3 = finding(unownedAsset);
        UUID coordinating = teams.createTeam("Coordination", null, null, "admin").id();
        UUID lead = member();
        int assignmentsBefore = jdbc.queryForObject("SELECT count(*) FROM ownership_assignment WHERE team_id IS NOT NULL", Integer.class);

        SubmitInvestigationRequest submit = new SubmitInvestigationRequest();
        submit.setLeadPrincipalId(lead);
        submit.setCoordinatingTeamId(coordinating);
        investigations.submitInvestigation(tenant.getId(), cve, submit, "admin");
        maintenance.runForTenant(tenant);
        enter();

        assertThat(ownerOf(f1)).isEqualTo(payments);
        assertThat(ownerOf(f2)).isEqualTo(platform);
        assertThat(ownerOf(f3)).as("an unowned finding stays unowned, no first-owner or coordinator fallback").isNull();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_assignment WHERE team_id = ?", Integer.class, coordinating)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_assignment WHERE team_id IS NOT NULL", Integer.class)).isEqualTo(assignmentsBefore);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings WHERE vulnerability_id = ? AND (assignee_principal_id IS NOT NULL OR owner_group IS NOT NULL)",
                Integer.class, vulnerability)).as("no finding is stamped with the lead or the coordinating team").isZero();
    }

    private UUID ownerOf(UUID finding) {
        return jdbc.queryForObject("""
                SELECT e.owner_team_id FROM findings f LEFT JOIN ownership_effective_assignment e ON e.subject_id = f.ownership_subject_id
                 WHERE f.id = ?""", UUID.class, finding);
    }

    private UUID host() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, "host-" + id, "host-" + id);
        inventory.subjectForAsset(id).orElseThrow();
        return id;
    }

    private UUID ownedHost(UUID team) {
        UUID id = host();
        claims.recordClaim(new ClaimRequest(inventory.subjectForAsset(id).orElseThrow(), team, null, "SERVICENOW", "SERVICENOW", null,
                "servicenow:cmdb_ci:ci-" + id + ":support_group", "v1", "servicenow-cmdb-1", Instant.now(), null, null, null, "test"));
        return id;
    }

    private UUID finding(UUID asset) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, vulnerability_id, asset_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 7.0, 0.9, 'OPEN', 'VULNERABILITY', ?, ?)""",
                id, tenant.getId(), "J-" + id.toString().substring(0, 8), vulnerability, asset);
        findingSubjects.subjectForFinding(id);
        return id;
    }

    private UUID member() {
        UUID user = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> {
            jdbc.update("""
                    INSERT INTO platform.app_users (id, external_subject, email, display_name, status, platform_owner, created_at, updated_at)
                    VALUES (?, ?, ?, 'Lead', 'ACTIVE', false, now(), now())""", user, user + "@example.test", user + "@example.test");
            jdbc.update("""
                    INSERT INTO platform.tenant_memberships (id, tenant_id, user_id, role, status, created_at, updated_at)
                    VALUES (?, ?, ?, 'SECURITY_ANALYST', 'ACTIVE', now(), now())""", UUID.randomUUID(), tenant.getId(), user);
        });
        enter();
        return user;
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
