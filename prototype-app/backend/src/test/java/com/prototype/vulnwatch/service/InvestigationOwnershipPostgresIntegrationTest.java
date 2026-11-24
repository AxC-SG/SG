package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Investigation;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.InvestigationService.InvestigationUpdateRequest;
import com.prototype.vulnwatch.service.InvestigationService.SubmitInvestigationRequest;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.ManualAssignmentService;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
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
import org.springframework.web.server.ResponseStatusException;

/** Real-PostgreSQL proof for the investigation lead principal and coordinating team (Release 3 C1). */
@PostgresIntegrationTest
class InvestigationOwnershipPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("investigation_owner");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private InvestigationService investigations;
    @Autowired private ManualAssignmentService assignments;
    @Autowired private TeamNamespaceService teams;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private CveWorkflowFacade workflow;
    @Autowired private CveDetailQueryFacade detail;

    private Tenant tenant;
    private UUID team;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        tenant = newTenant();
        authority(tenant, "CORE", "CANONICAL");
        enter(tenant);
        team = teams.createTeam("Payments", null, null, "admin").id();
        vulnerability = vulnerability();
        as("TENANT_ADMIN", "admin");
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void analystLeadMayAssignAffectedSubject() {
        UUID lead = member(tenant, "ACTIVE");
        UUID host = host();
        finding(host);
        investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(lead, null), "admin");

        assignments.assign(host, "HOST", team, "triage", null, null, lead.toString(), lead);

        assertThat(jdbc.queryForObject("SELECT owner_team_id FROM ownership_effective_assignment WHERE subject_id = ?", UUID.class, host))
                .isEqualTo(team);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_event WHERE event_type = 'OWNERSHIP_ANALYST_ASSIGNMENT'", Integer.class))
                .isEqualTo(1);
    }

    @Test
    void analystLeadCannotAssignSubjectOutsideInvestigation() {
        UUID lead = member(tenant, "ACTIVE");
        UUID affected = host();
        finding(affected);
        UUID unrelated = host();
        investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(lead, null), "admin");

        assertThatThrownBy(() -> assignments.assign(unrelated, "HOST", team, "triage", null, null, lead.toString(), lead))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(403));
    }

    @Test
    void analystNonLeadDenied() {
        UUID lead = member(tenant, "ACTIVE");
        UUID other = member(tenant, "ACTIVE");
        UUID host = host();
        finding(host);
        investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(lead, null), "admin");

        assertThatThrownBy(() -> assignments.assign(host, "HOST", team, "triage", null, null, other.toString(), other))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(403));
    }

    @Test
    void leadFromOtherTenantIs404() {
        Tenant elsewhere = newTenant();
        UUID foreign = member(elsewhere, "ACTIVE");
        enter(tenant);

        assertThatThrownBy(() -> investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(foreign, null), "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(404));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM investigations", Integer.class)).isZero();
    }

    @Test
    void leadMustBeActiveMember() {
        UUID suspended = member(tenant, "SUSPENDED");
        assertThatThrownBy(() -> investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(suspended, null), "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));

        UUID active = member(tenant, "ACTIVE");
        Investigation created = investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(active, null), "admin");
        InvestigationUpdateRequest update = new InvestigationUpdateRequest();
        update.setLeadPrincipalId(suspended);
        assertThatThrownBy(() -> investigations.updateInvestigation(tenant.getId(), created.getId(), update, "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));

        {
            UUID archivedTeam = teams.createTeam("Retired", null, null, "admin").id();
            jdbc.update("UPDATE team SET status = 'ARCHIVED' WHERE id = ?", archivedTeam);
            assertThatThrownBy(() -> investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(active, archivedTeam), "admin"))
                    .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
        }
    }

    @Test
    void coordinatingTeamIsNotOwnership() {
        UUID lead = member(tenant, "ACTIVE");
        UUID host = host();
        finding(host);
        int assignmentsBefore = jdbc.queryForObject("SELECT count(*) FROM ownership_assignment", Integer.class);

        Investigation saved = investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(lead, team), "admin");

        assertThat(jdbc.queryForObject("SELECT coordinating_team_id FROM investigations WHERE id = ?", UUID.class, saved.getId())).isEqualTo(team);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_assignment", Integer.class)).isEqualTo(assignmentsBefore);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings WHERE assignee_principal_id IS NOT NULL", Integer.class)).isZero();
        assertThat(jdbc.queryForList("SELECT owner_team_id FROM ownership_effective_assignment WHERE subject_id = ?", UUID.class, host))
                .allSatisfy(owner -> assertThat(owner).isNull());
    }

    @Test
    void actionEvidenceIsAppendOnlyAndConstrained() {
        UUID lead = member(tenant, "ACTIVE");
        Investigation saved = investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(lead, team), "admin");
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO investigation_action_evidence (id, investigation_id, cve_external_id, action_type, finding_count, payload_hash, actor)
                VALUES (?, ?, ?, 'NOTIFY_EXPORT', 3, 'abc', 'admin')""", id, saved.getId(), vulnerability.getExternalId());
        assertThatThrownBy(() -> jdbc.update("UPDATE investigation_action_evidence SET finding_count = 4 WHERE id = ?", id))
                .rootCause().hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.update("DELETE FROM investigation_action_evidence WHERE id = ?", id)).rootCause().hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO investigation_action_evidence (id, investigation_id, cve_external_id, action_type, payload_hash, actor)
                VALUES (?, ?, ?, 'BOGUS', 'abc', 'admin')""", UUID.randomUUID(), saved.getId(), vulnerability.getExternalId()))
                .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
    }

    @Test
    void analystCannotSelfAppointLeadWithoutScope() {
        UUID analyst = member(tenant, "ACTIVE");
        finding(host());
        as("SECURITY_ANALYST", analyst.toString());

        assertThatThrownBy(() -> investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(analyst, null), analyst.toString()))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(403));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM investigations", Integer.class)).isZero();
        assertThatThrownBy(() -> assignments.assign(host(), "HOST", team, "triage", null, null, analyst.toString(), analyst))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(403));
    }

    @Test
    void analystWithAssignedFindingMayBecomeLead() {
        UUID analyst = member(tenant, "ACTIVE");
        UUID host = host();
        finding(host, analyst);
        as("SECURITY_ANALYST", analyst.toString());

        Investigation saved = investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(analyst, null), analyst.toString());

        assertThat(saved.getLeadPrincipalId()).isEqualTo(analyst);
        assertThat(activities(saved.getId())).anySatisfy(d -> assertThat(d).contains(analyst.toString()));
    }

    @Test
    void analystLeadMayHandOverLead() {
        UUID first = member(tenant, "ACTIVE");
        UUID second = member(tenant, "ACTIVE");
        Investigation saved = investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(first, null), "admin");
        as("SECURITY_ANALYST", first.toString());
        InvestigationUpdateRequest handOver = new InvestigationUpdateRequest();
        handOver.setLeadPrincipalId(second);
        handOver.setCoordinatingTeamId(team);

        Investigation updated = investigations.updateInvestigation(tenant.getId(), saved.getId(), handOver, first.toString());

        assertThat(updated.getLeadPrincipalId()).isEqualTo(second);
        assertThat(updated.getCoordinatingTeamId()).isEqualTo(team);
        assertThat(activities(saved.getId())).anySatisfy(d -> assertThat(d).contains(second.toString())).anySatisfy(d -> assertThat(d).contains(team.toString()));
        InvestigationUpdateRequest back = new InvestigationUpdateRequest();
        back.setLeadPrincipalId(first);
        assertThatThrownBy(() -> investigations.updateInvestigation(tenant.getId(), saved.getId(), back, first.toString()))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(403));
    }

    @Test
    void tenantAdminMaySetAnyActiveLead() {
        UUID lead = member(tenant, "ACTIVE");
        UUID other = member(tenant, "ACTIVE");
        Investigation saved = investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(lead, null), "admin");
        InvestigationUpdateRequest change = new InvestigationUpdateRequest();
        change.setLeadPrincipalId(other);

        assertThat(investigations.updateInvestigation(tenant.getId(), saved.getId(), change, "admin").getLeadPrincipalId()).isEqualTo(other);
    }

    @Test
    void analystLeadOfClosedInvestigationDenied() {
        UUID lead = member(tenant, "ACTIVE");
        UUID host = host();
        finding(host);
        Investigation saved = investigations.submitInvestigation(tenant.getId(), vulnerability.getExternalId(), submit(lead, null), "admin");
        InvestigationUpdateRequest close = new InvestigationUpdateRequest();
        close.setStatus(Investigation.InvestigationStatus.CLOSED);
        investigations.updateInvestigation(tenant.getId(), saved.getId(), close, "admin");

        assertThatThrownBy(() -> assignments.assign(host, "HOST", team, "triage", null, null, lead.toString(), lead))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(403));
    }

    @Test
    void investigationReadDtoCarriesLeadAndCoordinatingTeam() {
        UUID lead = member(tenant, "ACTIVE");

        var written = workflow.submitInvestigation(vulnerability.getExternalId(), submit(lead, team)).getBody();

        assertThat(written.leadPrincipalId).isEqualTo(lead);
        assertThat(written.coordinatingTeamId).isEqualTo(team);
        var read = detail.getCveDetail(vulnerability.getExternalId()).getBody().investigations;
        assertThat(read).singleElement().satisfies(dto -> {
            assertThat(dto.leadPrincipalId).isEqualTo(lead);
            assertThat(dto.coordinatingTeamId).isEqualTo(team);
        });
    }

    private java.util.List<String> activities(Long investigationId) {
        return jdbc.queryForList("SELECT description FROM investigation_activities WHERE investigation_id = ?", String.class, investigationId);
    }

    private void as(String role, String principal) {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(principal, "n/a",
                java.util.List.of(new SimpleGrantedAuthority("ROLE_" + role))));
    }

    private SubmitInvestigationRequest submit(UUID lead, UUID coordinatingTeam) {
        SubmitInvestigationRequest request = new SubmitInvestigationRequest();
        request.setLeadPrincipalId(lead);
        request.setCoordinatingTeamId(coordinatingTeam);
        return request;
    }

    private Tenant newTenant() {
        String slug = "inv-own-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        return tenantService.resolveTenantUuid(created.getId());
    }

    private UUID member(Tenant in, String status) {
        UUID user = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> {
            jdbc.update("""
                    INSERT INTO platform.app_users (id, external_subject, email, display_name, status, platform_owner, created_at, updated_at)
                    VALUES (?, ?, ?, 'Analyst', 'ACTIVE', false, now(), now())""", user, user + "@example.test", user + "@example.test");
            jdbc.update("""
                    INSERT INTO platform.tenant_memberships (id, tenant_id, user_id, role, status, created_at, updated_at)
                    VALUES (?, ?, ?, 'SECURITY_ANALYST', ?, now(), now())""", UUID.randomUUID(), in.getId(), user, status);
        });
        enter(tenant);
        return user;
    }

    private UUID host() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, id.toString(), id.toString());
        UUID subject = inventory.subjectForAsset(id).orElseThrow();
        assets.put(subject, id);
        return subject;
    }

    private final java.util.Map<UUID, UUID> assets = new java.util.HashMap<>();

    private void finding(UUID subject) {
        finding(subject, null);
    }

    private void finding(UUID subject, UUID assignee) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id, assignee_principal_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?, ?)""",
                id, tenant.getId(), "I-" + id.toString().substring(0, 8), assets.get(subject), subject, vulnerability.getId(), assignee);
    }

    private Vulnerability vulnerability() {
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Investigation ownership test CVE");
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
