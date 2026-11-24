package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.dto.FindingWorkflowUpdateRequest;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.FindingWorkflowService.BulkOutcome;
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
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/** Real-PostgreSQL proof for the finding assignee as an application principal (Release 3 F8, MVP §9.8, §9.10). */
@PostgresIntegrationTest
class FindingAssigneePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("finding_assignee");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.findings", () -> "*");
    }

    @Autowired private FindingWorkflowService workflow;
    @Autowired private FindingRepository findings;
    @Autowired private TeamNamespaceService teams;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        tenant = newTenant();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", tenant.getId()));
        enter(tenant);
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("analyst-1", "n/a",
                List.of(new SimpleGrantedAuthority("ROLE_SECURITY_ANALYST"))));
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Assignee test CVE");
        v.setDescriptionSnippet("test");
        v.setSeverity("HIGH");
        v.setCvssScore(7.0);
        v.setPublishedAt(Instant.now());
        v.setLastModifiedAt(Instant.now());
        vulnerability = vulnerabilities.save(v);
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void assigneeMustBeActiveMember() {
        UUID active = member(tenant, "ACTIVE", "ACTIVE");
        UUID suspendedMember = member(tenant, "SUSPENDED", "ACTIVE");
        UUID inactiveUser = member(tenant, "ACTIVE", "DISABLED");
        Tenant other = newTenant();
        UUID otherTenantMember = member(other, "ACTIVE", "ACTIVE");
        enter(tenant);
        UUID finding = finding("VULNERABILITY", null);

        workflow.updateWorkflow(finding, assign(active, null));
        assertThat(assignee(finding)).isEqualTo(active);

        assertThatThrownBy(() -> workflow.updateWorkflow(finding, assign(suspendedMember, null)))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(400));
        assertThatThrownBy(() -> workflow.updateWorkflow(finding, assign(inactiveUser, null)))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(400));
        assertThatThrownBy(() -> workflow.updateWorkflow(finding, assign(otherTenantMember, null)))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(404));
        assertThat(assignee(finding)).as("a refused assignee leaves the previous one").isEqualTo(active);
    }

    @Test
    void assigneeDoesNotChangeOwnership() {
        UUID team = teams.createTeam("Payments", null, null, "admin").id();
        UUID subject = host("pay-1");
        claims.recordClaim(new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, "cmdb:" + subject, "v1", "sn",
                Instant.now(), null, null, null, "sn"));
        UUID finding = finding("VULNERABILITY", subject);
        UUID principal = member(tenant, "ACTIVE", "ACTIVE");
        Map<String, Object> before = ownershipState(finding);

        workflow.updateWorkflow(finding, assign(principal, null));

        assertThat(assignee(finding)).isEqualTo(principal);
        assertThat(ownershipState(finding)).isEqualTo(before);
        assertThat(before.get("owner_team_id")).isEqualTo(team);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM finding_events WHERE finding_id = ? AND event_type = 'ASSIGNED' AND details_json::text LIKE ?",
                Integer.class, finding, "%" + principal + "%")).isEqualTo(1);
    }

    @Test
    void ownerGroupRejectedForCanonicalFinding() {
        UUID finding = finding("VULNERABILITY", null);

        assertThatThrownBy(() -> workflow.updateWorkflow(finding, assign(null, "Security Operations")))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> {
                    assertThat(e.getStatusCode().value()).isEqualTo(409);
                    assertThat(e.getReason()).startsWith("OWNER_GROUP_CANONICAL");
                });
        assertThat(jdbc.queryForObject("SELECT owner_group FROM findings WHERE id = ?", String.class, finding)).isNull();
    }

    @Test
    void ownerGroupStillAcceptedForLegacyDomain() {
        // An AI finding's domain (AI_GRID) is still legacy here.
        UUID finding = finding("AI_POSTURE", null);

        workflow.updateWorkflow(finding, assign(null, "Security Operations"));

        assertThat(jdbc.queryForObject("SELECT owner_group FROM findings WHERE id = ?", String.class, finding)).isEqualTo("Security Operations");
    }

    @Test
    void mixedBulkRejectsCanonicalRowsAndAppliesNothingToThemHalfWay() {
        UUID canonical = finding("VULNERABILITY", null);
        UUID legacy = finding("AI_POSTURE", null);
        UUID principal = member(tenant, "ACTIVE", "ACTIVE");

        BulkOutcome outcome = workflow.updateWorkflowBulkOutcomeByIds(List.of(canonical, legacy), assign(principal, "Security Operations"));

        assertThat(outcome.updated()).isEqualTo(1);
        assertThat(outcome.rejected()).singleElement().satisfies(rejection -> {
            assertThat(rejection.findingId()).isEqualTo(canonical);
            assertThat(rejection.status()).isEqualTo(409);
        });
        assertThat(assignee(canonical)).isNull();
        assertThat(jdbc.queryForObject("SELECT owner_group FROM findings WHERE id = ?", String.class, canonical)).isNull();
        assertThat(assignee(legacy)).isEqualTo(principal);
        assertThat(jdbc.queryForObject("SELECT owner_group FROM findings WHERE id = ?", String.class, legacy)).isEqualTo("Security Operations");
    }

    @Test
    void bulkAssigneeAloneAppliesToCanonicalRows() {
        UUID canonical = finding("VULNERABILITY", null);
        UUID principal = member(tenant, "ACTIVE", "ACTIVE");

        BulkOutcome outcome = workflow.updateWorkflowBulkOutcomeByIds(List.of(canonical), assign(principal, null));

        assertThat(outcome.updated()).isEqualTo(1);
        assertThat(outcome.rejected()).isEmpty();
        assertThat(assignee(canonical)).isEqualTo(principal);
    }

    @Test
    void bulkRoutesSuppressionThroughTheCanonicalWriter() {
        // The bulk path must not become a second suppression writer: an accepted risk without a control is still refused
        // by the exception policy, and a valid false positive is stored with its type by CanonicalSuppressionMutationService.
        UUID id = finding("VULNERABILITY", null);

        workflow.updateWorkflowBulkOutcomeByIds(List.of(id), new FindingWorkflowUpdateRequest("SUPPRESSED", null, null, null, "Scanner misread",
                null, "analyst", "FALSE_POSITIVE", null, null, null));

        assertThat(jdbc.queryForObject("SELECT status || ':' || exception_type FROM findings WHERE id = ?", String.class, id))
                .isEqualTo("SUPPRESSED:FALSE_POSITIVE");
    }

    private static FindingWorkflowUpdateRequest assign(UUID principal, String ownerGroup) {
        return new FindingWorkflowUpdateRequest(null, null, ownerGroup, null, null, null, "analyst", null, null, null, principal);
    }

    private UUID assignee(UUID finding) {
        return jdbc.queryForObject("SELECT assignee_principal_id FROM findings WHERE id = ?", UUID.class, finding);
    }

    private Map<String, Object> ownershipState(UUID finding) {
        return jdbc.queryForMap("""
                SELECT f.ownership_subject_id, e.owner_team_id, e.ownership_status, e.ownership_assignment_id,
                       (SELECT count(*) FROM ownership_assignment) AS assignments, (SELECT count(*) FROM ownership_claim) AS claims
                  FROM findings f LEFT JOIN ownership_effective_assignment e ON e.subject_id = f.ownership_subject_id WHERE f.id = ?""", finding);
    }

    private UUID host(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, id.toString(), name);
        return inventory.subjectForAsset(id).orElseThrow();
    }

    private UUID finding(String kind, UUID subject) {
        if (subject == null && "VULNERABILITY".equals(kind)) subject = host("h-" + UUID.randomUUID().toString().substring(0, 6));
        UUID asset = subject == null ? null : jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', ?, ?, ?, ?)""",
                id, TenantContext.getCurrentTenantId(), "A-" + id.toString().substring(0, 8), kind, asset, subject, vulnerability.getId());
        return id;
    }

    /** A platform user with a membership of {@code in}; returns the user ID. */
    private UUID member(Tenant in, String membershipStatus, String userStatus) {
        UUID[] id = new UUID[1];
        TenantContext.runAsPlatform(() -> {
            AppUser user = new AppUser();
            user.setExternalSubject("m-" + UUID.randomUUID() + "@example.test");
            user.setEmail(user.getExternalSubject());
            user.setDisplayName("Member");
            user.setStatus(userStatus);
            user.setPlatformOwner(false);
            AppUser saved = users.save(user);
            TenantMembership membership = new TenantMembership();
            membership.setUser(saved);
            membership.setTenant(in);
            membership.setRole("SECURITY_ANALYST");
            membership.setStatus(membershipStatus);
            memberships.save(membership);
            id[0] = saved.getId();
        });
        return id[0];
    }

    private Tenant newTenant() {
        TenantContext.clear();
        String slug = "asg-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        return tenantService.resolveTenantUuid(created.getId());
    }

    private void enter(Tenant in) {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(in.getId());
        TenantContext.setCurrentSchemaName(in.getSchemaName());
    }
}
