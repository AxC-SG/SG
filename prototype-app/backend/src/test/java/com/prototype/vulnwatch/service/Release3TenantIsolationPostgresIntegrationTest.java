package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.EntraDirectoryClient;
import com.prototype.vulnwatch.client.OktaDirectoryClient;
import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.CampaignExceptionStatus;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignCreateRequest;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignExceptionRequest;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignExceptionStatusUpdateRequest;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantDataCipher;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.InvestigationService.SubmitInvestigationRequest;
import com.prototype.vulnwatch.service.ownership.AiSubjectAdapter;
import com.prototype.vulnwatch.service.ownership.EntraSourceRequest;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.ManualAssignmentService;
import com.prototype.vulnwatch.service.ownership.OktaSourceRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipMaintenanceJob;
import com.prototype.vulnwatch.service.ownership.OwnershipReviewService;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.service.ownership.directory.DirectorySyncScheduler;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.server.ResponseStatusException;

/**
 * Ownership Release 3 F7: MVP section 11 tenant-isolation tests 1 to 12 for every table and controller Release 3 added.
 *
 * <p>Release 3 tables (tenant migrations V82 to V89): the new {@code finding_exception_policy} (V83) and
 * {@code investigation_action_evidence} (V88), and the columns added to {@code findings}, {@code finding_events},
 * {@code finding_suppression_requests} (V82 to V87), {@code campaign_exceptions} (V86), {@code investigations} and
 * {@code investigation_runbook} (V88), {@code ai_security_artifacts} and {@code ai_grid_systems} (V89). No Release 3
 * migration adds a platform table.
 *
 * <p>Release 3 controllers and endpoints: GET /api/findings/{id}/exception, GET /api/ownership/principals[/{id}],
 * GET /api/ownership/exceptions-by-team and the widened coverage read, the ENTRA and OKTA branches of
 * /api/ownership/identity-sources, PATCH /api/ownership/review-items/{id} (AI Grid anomaly review), PUT
 * /api/ai-artifacts/{id}/owner, the ownerTeamId filters of /api/ai-security, GET /api/campaigns/{id}/members?q=,
 * the CVE coverage and notification endpoints of /api/cve-detail/{cveId}, and the ticket preview and create calls.
 *
 * <p>Scheduled jobs Release 3 added or widened: {@link CampaignExceptionExpiryJob}, {@code DirectorySyncScheduler}
 * (Entra, Okta) and the AI registration steps of {@code OwnershipMaintenanceJob}.
 *
 * <p>Method names carry their section 11 number (t01 to t12). A test that does not apply to a subject is not skipped:
 * {@link #notApplicableCasesStateTheirReason} records the subject and the reason, and the report
 * task-F7a-report.md carries the full table-by-test matrix.
 */
@PostgresControllerIntegrationTest
class Release3TenantIsolationPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("release3_isolation");
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));
    private static final String GUID = "11111111-2222-3333-4444-555555555555";
    private static final String RLS_ROLE = "release3_rls_role";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("APP_JWT_HMAC_SECRET", () -> "release3-isolation-regression-secret-32-bytes");
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
        registry.add("app.ownership.entra.directory-enabled", () -> "true");
        registry.add("app.ownership.okta.directory-enabled", () -> "true");
        registry.add("app.ownership.read-waves.campaigns", () -> "*");
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantDataCipher cipher;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private TeamNamespaceService teams;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private ManualAssignmentService assignments;
    @Autowired private CampaignService campaigns;
    @Autowired private CampaignExceptionExpiryJob expiryJob;
    @Autowired private InvestigationService investigations;
    @Autowired private DirectorySyncScheduler directorySync;
    @Autowired private IdentitySourceService sources;
    @Autowired private AiSubjectAdapter ai;
    @Autowired private OwnershipReviewService reviews;
    @Autowired private OwnershipMaintenanceJob maintenance;
    @MockitoBean private EntraDirectoryClient entraClient;
    @MockitoBean private OktaDirectoryClient oktaClient;

    /** One tenant's fixture. Both tenants carry the same shape so every assertion can be run from either side. */
    private static final class Side {
        Tenant tenant;
        String tag;
        UUID team;
        String teamName;
        UUID subject;
        UUID finding;
        UUID member;
        UUID campaign;
        UUID entraSource;
        UUID oktaSource;
        UUID artifact;
        UUID artifactSubject;
        UUID review;
        Long investigation;
        String token;
    }

    private static Side a;
    private static Side b;
    private static String cve;
    private static UUID cveId;

    @BeforeEach
    void seedOnce() {
        if (a != null) return;
        cveId = UUID.randomUUID();
        cve = "CVE-2099-" + (100000 + (int) (Math.random() * 899999));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Release 3 isolation fixture', 'HIGH', false, now(), now())""", cveId, cve));
        a = seed(tenantService.getDefaultTenant(), "a");
        String slug = "r3-iso-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        b = seed(tenantService.resolveTenantUuid(created.getId()), "b");
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ===== T1: CRUD isolation for every new table and controller =====================================================

    /** Release 3 tenant tables whose rows must be invisible across tenants; the number is the rows seeded for the owner. */
    @ParameterizedTest(name = "{0}: forced RLS, non-null tenant_id and no cross-tenant rows")
    @CsvSource({
            "finding_exception_policy,1",
            "investigation_action_evidence,1",
            "investigations,1",
            "investigation_runbook,0",
            "campaign_exceptions,1",
            "ai_security_artifacts,1",
            "ai_grid_systems,1",
            "finding_suppression_requests,0",
            "finding_events,0",
            "findings,1"
    })
    void t01_tableIsForcedRlsNonNullTenantIdAndInvisibleToTheOtherTenant(String table, int expectedForOwner) throws Exception {
        for (Side owner : List.of(a, b)) {
            Side other = owner == a ? b : a;
            assertThat(catalogBoolean(owner, table, "c.relrowsecurity")).as(table + " RLS enabled").isTrue();
            assertThat(catalogBoolean(owner, table, "c.relforcerowsecurity")).as(table + " RLS forced").isTrue();
            assertThat(jdbcString("SELECT is_nullable FROM information_schema.columns WHERE table_schema = ? AND table_name = ? AND column_name = 'tenant_id'",
                    owner.tenant.getSchemaName(), table)).as(table + ".tenant_id nullability").isEqualTo("NO");
            assertThat(policyCount(owner, table)).as(table + " tenant_isolation policy").isGreaterThanOrEqualTo(1);
            try (Connection c = runtimeConnection()) {
                c.createStatement().execute("SET ROLE " + RLS_ROLE);
                setTenant(c, owner.tenant.getId());
                int own = count(c, owner, table);
                if (expectedForOwner > 0) assertThat(own).as(table + " rows visible to its own tenant").isGreaterThanOrEqualTo(expectedForOwner);
                setTenant(c, other.tenant.getId());
                assertThat(count(c, owner, table)).as(table + " rows visible when the session names the other tenant").isZero();
                c.createStatement().execute("RESET app.current_tenant_id");
                assertThat(count(c, owner, table)).as(table + " rows visible with no tenant context").isZero();
            }
        }
    }

    @Test
    void t01_newTableWritesAreStampedToTheCallersTenantOnly() throws Exception {
        try (Connection c = runtimeConnection()) {
            c.createStatement().execute("SET ROLE " + RLS_ROLE);
            setTenant(c, a.tenant.getId());
            String sql = "INSERT INTO " + a.tenant.getSchemaName()
                    + ".finding_exception_policy (tenant_id, finding_kind, severity, max_days) VALUES (?::uuid, 'AI_POSTURE', 'LOW', 30)";
            try (PreparedStatement own = c.prepareStatement(sql)) {
                own.setString(1, a.tenant.getId().toString());
                assertThat(own.executeUpdate()).isEqualTo(1);
            }
            try (PreparedStatement spoof = c.prepareStatement(sql.replace("'LOW'", "'MEDIUM'"))) {
                spoof.setString(1, b.tenant.getId().toString());
                assertThatThrownBy(spoof::executeUpdate).isInstanceOf(SQLException.class)
                        .satisfies(ex -> assertThat(((SQLException) ex).getSQLState()).as("RLS WITH CHECK").isEqualTo("42501"));
            }
            c.createStatement().execute("RESET app.current_tenant_id");
            try (PreparedStatement none = c.prepareStatement(sql.replace("'LOW'", "'CRITICAL'"))) {
                none.setString(1, a.tenant.getId().toString());
                assertThatThrownBy(none::executeUpdate).isInstanceOf(SQLException.class)
                        .satisfies(ex -> assertThat(((SQLException) ex).getSQLState()).isEqualTo("42501"));
            }
        }
    }

    @Test
    void t01_eachTenantSeesOnlyItsOwnRowsThroughTheControllers() throws Exception {
        for (Side s : List.of(a, b)) {
            Side other = s == a ? b : a;
            String auth = "Bearer " + s.token;
            String principals = body(get("/api/ownership/principals").param("q", s.tag + "-member").header("Authorization", auth), 200);
            assertThat(json.readTree(principals)).extracting(n -> n.get("id").asText()).containsExactly(s.member.toString());
            String sourcesBody = body(get("/api/ownership/identity-sources").header("Authorization", auth), 200);
            assertThat(sourcesBody).contains(s.entraSource.toString(), s.oktaSource.toString())
                    .doesNotContain(other.entraSource.toString()).doesNotContain(other.oktaSource.toString());
            String exceptions = body(get("/api/ownership/exceptions-by-team").header("Authorization", auth), 200);
            assertThat(exceptions).doesNotContain(other.team.toString()).doesNotContain(other.teamName);
            body(get("/api/campaigns/{id}", s.campaign).header("Authorization", auth), 200);
            body(get("/api/findings/{id}/exception", s.finding).header("Authorization", auth), 200);
            String reviewList = body(get("/api/ownership/review-items").param("state", "OPEN").param("type", "CONFLICT").header("Authorization", auth), 200);
            assertThat(reviewList).contains(s.review.toString()).doesNotContain(other.review.toString());
        }
    }

    // ===== T2: cross-tenant foreign keys ================================================================================

    /** Every Release 3 tenant-to-tenant reference carries tenant_id in its foreign key. */
    @ParameterizedTest(name = "{0}.{1} is covered by a tenant-inclusive foreign key")
    @CsvSource({
            "investigations,coordinating_team_id",
            "investigation_action_evidence,investigation_id",
            "investigation_action_evidence,team_id",
            "ai_security_artifacts,ownership_subject_id",
            "ai_grid_systems,ownership_subject_id",
            "finding_suppression_requests,owner_team_id_at_request",
            "finding_suppression_requests,ownership_assignment_id_at_request",
            "finding_events,owner_team_id",
            "finding_events,ownership_assignment_id",
            "campaign_findings,owner_team_id_at_add",
            "campaign_findings,ownership_assignment_id_at_add"
    })
    void t02_foreignKeyIncludesTenantId(String table, String column) {
        List<String> columns = TenantContext.runAsPlatform(() -> jdbc.queryForList("""
                SELECT string_agg(att.attname, ',' ORDER BY k.ord)
                  FROM pg_constraint con
                  JOIN pg_class cls ON cls.oid = con.conrelid
                  JOIN pg_namespace ns ON ns.oid = cls.relnamespace
                  CROSS JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                  JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = k.attnum
                 WHERE con.contype = 'f' AND ns.nspname = ? AND cls.relname = ?
                 GROUP BY con.oid""", String.class, a.tenant.getSchemaName(), table));
        assertThat(columns).as(table + " foreign keys").anySatisfy(fk -> assertThat(fk).startsWith("tenant_id,").contains(column));
    }

    /** lead_principal_id points at platform.app_users by design; the service validates the active workspace membership (t03). */
    @Test
    void t02_leadPrincipalForeignKeysTargetPlatformUsers() {
        for (String table : List.of("investigations", "investigation_runbook")) {
            Integer fks = TenantContext.runAsPlatform(() -> jdbc.queryForObject("""
                    SELECT count(*) FROM pg_constraint con JOIN pg_class cls ON cls.oid = con.conrelid JOIN pg_namespace ns ON ns.oid = cls.relnamespace
                      JOIN pg_class ref ON ref.oid = con.confrelid
                     WHERE con.contype = 'f' AND ns.nspname = ? AND cls.relname = ? AND ref.relname = 'app_users' AND con.conname LIKE '%lead_principal_fk'""",
                    Integer.class, a.tenant.getSchemaName(), table));
            assertThat(fks).as(table + ".lead_principal_id FK to platform.app_users").isEqualTo(1);
        }
    }

    @Test
    void t02_aTeamOfAnotherTenantCannotBeReferencedByEvidenceInvestigationsOrSnapshots() {
        in(a, () -> {
            assertFkRejected("""
                    INSERT INTO investigation_action_evidence (id, investigation_id, cve_external_id, action_type, team_id, payload_hash, actor)
                    VALUES (?, ?, ?, 'NOTIFY_EXPORT', ?, 'h', 'x')""", UUID.randomUUID(), a.investigation, cve, b.team);
            assertFkRejected("UPDATE investigations SET coordinating_team_id = ? WHERE id = ?", b.team, a.investigation);
            assertFkRejected("""
                    INSERT INTO finding_events (id, actor, created_at, event_type, summary, finding_id, owner_team_id)
                    VALUES (?, 'x', now(), 'SUPPRESSED', 's', ?, ?)""", UUID.randomUUID(), a.finding, b.team);
            assertFkRejected("""
                    INSERT INTO finding_suppression_requests (id, finding_id, finding_kind, requested_by, decision_due_at, reason, owner_team_id_at_request)
                    VALUES (?, ?, 'VULNERABILITY', 'x', now(), 'r', ?)""", UUID.randomUUID(), a.finding, b.team);
            return null;
        });
    }

    @Test
    void t02_anAiSubjectOfAnotherTenantCannotBeLinkedToAnArtifactOrSystem() {
        in(a, () -> {
            assertFkRejected("UPDATE ai_security_artifacts SET ownership_subject_id = ? WHERE id = ?", b.artifactSubject, a.artifact);
            UUID system = jdbc.queryForObject("SELECT id FROM ai_grid_systems LIMIT 1", UUID.class);
            assertFkRejected("UPDATE ai_grid_systems SET ownership_subject_id = ? WHERE id = ?", b.artifactSubject, system);
            return null;
        });
    }

    @Test
    void t02_aRowStampedWithAnotherTenantIdFailsItsTenantInclusiveForeignKey() {
        in(a, () -> {
            // A's own team and A's own investigation, but the row claims tenant B: (tenant_id, team_id) has no match.
            assertFkRejected("""
                    INSERT INTO investigation_action_evidence (tenant_id, id, investigation_id, cve_external_id, action_type, team_id, payload_hash, actor)
                    VALUES (?, ?, ?, ?, 'NOTIFY_EXPORT', ?, 'h', 'x')""", b.tenant.getId(), UUID.randomUUID(), a.investigation, cve, a.team);
            return null;
        });
    }

    // ===== T3: cross-tenant IDOR rejection ============================================================================

    @Test
    void t03_wrongTenantIdsReturn404FromEveryReleaseThreeController() throws Exception {
        String auth = "Bearer " + a.token;
        // The same calls succeed for the owning tenant, so a 404 below is isolation and not a malformed request.
        body(get("/api/ownership/identity-sources/{id}", a.entraSource).header("Authorization", auth), 200);
        body(get("/api/campaigns/{id}", a.campaign).header("Authorization", auth), 200);

        notFound(get("/api/findings/{id}/exception", b.finding).header("Authorization", auth));
        notFound(get("/api/ownership/principals/{id}", b.member).header("Authorization", auth));
        notFound(get("/api/campaigns/{id}", b.campaign).header("Authorization", auth));
        notFound(get("/api/campaigns/{id}/members", b.campaign).header("Authorization", auth));
        notFound(get("/api/campaigns/{id}/owner-buckets", b.campaign).header("Authorization", auth));
        notFound(get("/api/campaigns/{id}/reconciliation", b.campaign).header("Authorization", auth));
        notFound(patch("/api/ownership/review-items/{id}", b.review).contentType(MediaType.APPLICATION_JSON)
                .content("{\"state\":\"DISMISSED\"}").header("Authorization", auth));
        notFound(post("/api/findings/{id}/ticket", b.finding).contentType(MediaType.APPLICATION_JSON).content("{}").header("Authorization", auth));
        notFound(put("/api/findings/{id}/workflow", b.finding).contentType(MediaType.APPLICATION_JSON)
                .content("{\"assigneePrincipalId\":\"" + a.member + "\"}").header("Authorization", auth));
        notFound(put("/api/ai-artifacts/{id}/owner", b.artifact).contentType(MediaType.APPLICATION_JSON)
                .content("{\"teamId\":\"" + UUID.randomUUID() + "\",\"reason\":\"idor probe\"}").header("Idempotency-Key", "idor-probe").header("Authorization", auth));
        assertThat(jdbcAs(b, "SELECT state FROM ownership_review_item WHERE id = ?", b.review)).as("B's review item is untouched").isEqualTo("OPEN");
    }

    @ParameterizedTest(name = "identity source action {0} on another tenant's source is 404")
    @ValueSource(strings = {"test", "preview", "enable", "sync", "pause", "resume", "disable"})
    void t03_identitySourceActionsOnAnotherTenantsEntraOrOktaSourceAre404(String action) throws Exception {
        for (UUID foreign : List.of(b.entraSource, b.oktaSource)) {
            notFound(post("/api/ownership/identity-sources/{id}/" + action, foreign).contentType(MediaType.APPLICATION_JSON).content("{}")
                    .header("Authorization", "Bearer " + a.token));
        }
        notFound(get("/api/ownership/identity-sources/{id}", b.entraSource).header("Authorization", "Bearer " + a.token));
        notFound(put("/api/ownership/identity-sources/{id}", b.oktaSource).contentType(MediaType.APPLICATION_JSON)
                .content("{\"kind\":\"OKTA\",\"displayName\":\"Renamed\"}").header("Authorization", "Bearer " + a.token));
        assertThat(jdbcAs(b, "SELECT display_name FROM identity_source WHERE id = ?", b.oktaSource)).as("B's source is untouched").isEqualTo("Okta " + b.tag);
    }

    @Test
    void t03_serviceLevelWrongTenantIdsAreRejected() {
        in(a, () -> {
            assertThatThrownBy(() -> campaigns.getDetail(a.tenant, b.campaign)).isInstanceOf(RuntimeException.class);
            assertThat(sources.get(b.entraSource)).isEmpty();
            assertThatThrownBy(() -> reviews.close(b.review, "DISMISSED", null, "a-admin"))
                    .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(404));
            return null;
        });
        assertThat(jdbcAs(b, "SELECT state FROM ownership_review_item WHERE id = ?", b.review)).isEqualTo("OPEN");
    }

    @Test
    void t03_investigationLeadAndCoordinatingTeamOfAnotherTenantAreRejected() {
        in(a, () -> {
            asAdmin();
            var lead = new InvestigationService.InvestigationUpdateRequest();
            lead.setLeadPrincipalId(b.member);
            assertThatThrownBy(() -> investigations.updateInvestigation(a.tenant.getId(), a.investigation, lead, "admin"))
                    .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isIn(400, 404));
            var team = new InvestigationService.InvestigationUpdateRequest();
            team.setCoordinatingTeamId(b.team);
            assertThatThrownBy(() -> investigations.updateInvestigation(a.tenant.getId(), a.investigation, team, "admin"))
                    .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isIn(400, 404));
            assertThat(jdbc.queryForObject("SELECT lead_principal_id FROM investigations WHERE id = ?", UUID.class, a.investigation)).isEqualTo(a.member);
            return null;
        });
    }

    // ===== T4: workers without a tenant context fail closed ============================================================

    @Test
    void t04_campaignExceptionExpiryJobFailsClosedWithoutTenantContext() {
        UUID exception = approvedExpired(a);
        TenantContext.clear();
        assertThatThrownBy(() -> expiryJob.expireInCurrentTenant()).isInstanceOf(IllegalStateException.class).hasMessageContaining("explicit tenant context");
        TenantContext.runAsPlatform(() -> assertThatThrownBy(() -> expiryJob.expireInCurrentTenant()).isInstanceOf(IllegalStateException.class));
        assertThat(jdbcAs(a, "SELECT status FROM campaign_exceptions WHERE id = ?", exception)).as("nothing expired").isEqualTo("APPROVED");
    }

    @Test
    void t04_directorySyncFailsClosedWithoutTenantContextForEntraAndOkta() {
        int runsA = jdbcCountAs(a, "SELECT count(*) FROM identity_import_run");
        assertThatThrownBy(() -> directorySync.runForTenant(null)).isInstanceOf(IllegalStateException.class).hasMessageContaining("explicit tenant context");
        assertThatThrownBy(() -> directorySync.runSource(null, a.entraSource, "ENTRA")).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("explicit tenant context");
        assertThatThrownBy(() -> directorySync.runSource(null, a.oktaSource, "OKTA")).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("explicit tenant context");
        assertThat(jdbcCountAs(a, "SELECT count(*) FROM identity_import_run")).isEqualTo(runsA);
        verifyNoInteractions(entraClient, oktaClient);
    }

    @Test
    void t04_aiRegistrationStepsOfTheMaintenanceJobFailClosedWithoutTenantContext() {
        String name = "unregistered-" + a.tag;
        in(a, () -> {
            jdbc.update("""
                    INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                        first_observed_at, last_observed_at)
                    VALUES (?, 'AWS', ?, 'AGENT', 'bedrock-agent', ?, '111111111111', 'us-east-1', now(), now())""", UUID.randomUUID(), "arn:" + name, name);
            return null;
        });
        // Without a tenant the connection carries the RLS sentinel tenant: each step either throws or finds no row, and
        // it never registers a subject for a tenant it was not scoped to.
        TenantContext.clear();
        assertThat(failsOrFindsNothing(() -> ai.registerArtifacts(100))).isTrue();
        assertThat(failsOrFindsNothing(() -> ai.registerSystems(100))).isTrue();
        assertThat(failsOrFindsNothing(() -> ai.syncEdges(100))).isTrue();
        TenantContext.runAsPlatform(() -> assertThat(failsOrFindsNothing(() -> ai.registerArtifacts(100))).isTrue());
        assertThat(jdbcCountAs(a, "SELECT count(*) FROM ai_security_artifacts WHERE name = '" + name + "' AND ownership_subject_id IS NOT NULL")).isZero();
    }

    // ===== T5: cache and idempotency collisions across tenants =========================================================

    @Test
    void t05_theSameIdempotencyKeyInTwoTenantsSuppressesNeitherWrite() {
        String key = "r3-iso-idem-" + UUID.randomUUID();
        UUID subjectA = in(a, () -> {
            asAdmin();
            UUID host = host("idem-a");
            assignments.assign(host, "HOST", a.team, "idempotency probe", null, key, "admin", null);
            assignments.assign(host, "HOST", a.team, "idempotency probe", null, key, "admin", null);
            return host;
        });
        UUID subjectB = in(b, () -> {
            asAdmin();
            UUID host = host("idem-b");
            assignments.assign(host, "HOST", b.team, "idempotency probe", null, key, "admin", null);
            return host;
        });
        assertThat(jdbcCountAs(a, "SELECT count(*) FROM ownership_claim WHERE subject_id = '" + subjectA + "' AND source_kind = 'MANUAL'"))
                .as("a replay inside tenant A writes once").isEqualTo(1);
        assertThat(jdbcCountAs(b, "SELECT count(*) FROM ownership_claim WHERE subject_id = '" + subjectB + "' AND source_kind = 'MANUAL'"))
                .as("tenant B's write with the same key is not suppressed by A's").isEqualTo(1);
    }

    @Test
    void t05_coverageAndNotificationReadsOfASharedCveAreTenantPartitioned() throws Exception {
        for (Side s : List.of(a, b)) {
            Side other = s == a ? b : a;
            String coverage = body(get("/api/cve-detail/{cve}/ownership-coverage", cve).header("Authorization", "Bearer " + s.token), 200);
            assertThat(coverage).contains(s.team.toString()).doesNotContain(other.team.toString()).doesNotContain(other.teamName);
            JsonNode preview = json.readTree(body(post("/api/cve-detail/{cve}/notifications/preview", cve).header("Authorization", "Bearer " + s.token), 200));
            assertThat(preview.get("recipients")).extracting(n -> n.get("teamId").asText()).containsExactly(s.team.toString());
        }
    }

    // ===== T6: cross-tenant ciphertext cannot decrypt =================================================================

    @Test
    void t06_entraAndOktaSourceCredentialsCannotBeDecryptedByAnotherTenant() throws Exception {
        for (UUID source : List.of(a.entraSource, a.oktaSource)) {
            String stored = jdbcAs(a, "SELECT credentials_enc FROM identity_source WHERE id = ?", source);
            assertThat(TenantDataCipher.isTenantCiphertext(stored)).isTrue();
            assertThat(cipher.decrypt(a.tenant.getId(), "identity_source.credentials", stored)).isNotBlank();
            assertThatThrownBy(() -> cipher.decrypt(b.tenant.getId(), "identity_source.credentials", stored)).isInstanceOf(RuntimeException.class);
            assertThatThrownBy(() -> cipher.decrypt(a.tenant.getId(), "other.purpose", stored)).isInstanceOf(RuntimeException.class);
        }
        String bStored = jdbcAs(b, "SELECT credentials_enc FROM identity_source WHERE id = ?", b.oktaSource);
        assertThatThrownBy(() -> cipher.decrypt(a.tenant.getId(), "identity_source.credentials", bStored)).isInstanceOf(RuntimeException.class);
        String view = body(get("/api/ownership/identity-sources/{id}", a.entraSource).header("Authorization", "Bearer " + a.token), 200);
        assertThat(view).doesNotContain("s3cret-" + a.tag).doesNotContain("ssws-" + a.tag).doesNotContain("enc:t1:");
    }

    // ===== T7 is not applicable to Release 3 tables; see notApplicableCasesStateTheirReason ============================

    // ===== T8: a provider cursor cannot be replayed into another tenant ================================================

    @Test
    void t08_aSourceCursorOfOneTenantIsNeverRunOrWrittenByAnotherTenantsWorker() {
        String cursor = "{\"users\":\"https://graph.microsoft.com/v1.0/users/delta?$deltatoken=tenant-b-only\"}";
        in(b, () -> {
            jdbc.update("UPDATE identity_source SET sync_cursor = ?, state = 'ENABLED' WHERE id = ?", cursor, b.entraSource);
            return null;
        });
        int runsA = jdbcCountAs(a, "SELECT count(*) FROM identity_import_run");
        int runsB = jdbcCountAs(b, "SELECT count(*) FROM identity_import_run");

        assertThat(directorySync.runSource(a.tenant, b.entraSource, "ENTRA")).as("tenant A's worker finds no such source").isEmpty();
        assertThat(directorySync.runSource(a.tenant, b.oktaSource, "OKTA")).isEmpty();

        assertThat(jdbcAs(b, "SELECT sync_cursor FROM identity_source WHERE id = ?", b.entraSource)).as("B's cursor is untouched").isEqualTo(cursor);
        assertThat(jdbcCountAs(a, "SELECT count(*) FROM identity_import_run")).isEqualTo(runsA);
        assertThat(jdbcCountAs(b, "SELECT count(*) FROM identity_import_run")).isEqualTo(runsB);
        assertThat(jdbcAs(a, "SELECT coalesce(sync_cursor, '') FROM identity_source WHERE id = ?", a.entraSource)).doesNotContain("tenant-b-only");
        verifyNoInteractions(entraClient, oktaClient);
    }

    // ===== T9: exception owner snapshots cannot reference another tenant's team or assignment ==========================

    @Test
    void t09_exceptionRequestAndDecisionSnapshotsRejectAnotherTenantsTeamAndAssignment() {
        String foreign = jdbcAs(b, "SELECT id::text FROM ownership_assignment LIMIT 1");
        assertThat(foreign).as("tenant B has an effective assignment to reference").isNotNull();
        UUID foreignAssignment = UUID.fromString(foreign);
        in(a, () -> {
            assertFkRejected("""
                    INSERT INTO finding_suppression_requests (id, finding_id, finding_kind, requested_by, decision_due_at, reason, ownership_assignment_id_at_request)
                    VALUES (?, ?, 'VULNERABILITY', 'x', now(), 'r', ?)""", UUID.randomUUID(), a.finding, foreignAssignment);
            assertFkRejected("""
                    INSERT INTO finding_events (id, actor, created_at, event_type, summary, finding_id, ownership_assignment_id)
                    VALUES (?, 'x', now(), 'SUPPRESSED', 's', ?, ?)""", UUID.randomUUID(), a.finding, foreignAssignment);
            return null;
        });
    }

    // ===== T10: expiry and reopen workers fail closed and stay inside their tenant =====================================

    @Test
    void t10_campaignExceptionExpiryInOneTenantNeverTouchesAnotherTenantsExceptions() {
        UUID inA = approvedExpired(a);
        UUID inB = approvedExpired(b);

        assertThat(expiryJob.expireForTenant(a.tenant)).isGreaterThanOrEqualTo(1);

        assertThat(jdbcAs(a, "SELECT status FROM campaign_exceptions WHERE id = ?", inA)).isEqualTo("EXPIRED");
        assertThat(jdbcAs(b, "SELECT status FROM campaign_exceptions WHERE id = ?", inB)).as("B's expired exception waits for B's own pass").isEqualTo("APPROVED");
        assertThat(expiryJob.expireForTenant(b.tenant)).isGreaterThanOrEqualTo(1);
        assertThat(jdbcAs(b, "SELECT status FROM campaign_exceptions WHERE id = ?", inB)).isEqualTo("EXPIRED");
        assertThat(jdbcCountAs(a, "SELECT count(*) FROM campaign_activities WHERE activity_type = 'EXCEPTION_EXPIRED' AND campaign_id = '" + b.campaign + "'")).isZero();
    }

    // ===== T11: campaign membership cannot attach another tenant's finding, team or assignment ========================

    @Test
    void t11_campaignMembershipRejectsAFindingTeamOrAssignmentOfAnotherTenant() throws Exception {
        UUID foreignAssignment = UUID.fromString(jdbcAs(b, "SELECT id::text FROM ownership_assignment LIMIT 1"));
        in(a, () -> {
            assertFkRejected("INSERT INTO campaign_findings (campaign_id, finding_id, added_by) VALUES (?, ?, 'x')", a.campaign, b.finding);
            assertFkRejected("UPDATE campaign_findings SET owner_team_id_at_add = ? WHERE campaign_id = ?", b.team, a.campaign);
            assertFkRejected("UPDATE campaign_findings SET ownership_assignment_id_at_add = ? WHERE campaign_id = ?", foreignAssignment, a.campaign);
            return null;
        });
        // The add-members action takes finding ids from the caller; another tenant's id is not a finding of this tenant.
        mvc.perform(post("/api/campaigns/{id}/members", a.campaign).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"findingIds\":[\"" + b.finding + "\"]}").header("Authorization", "Bearer " + a.token))
                .andExpect(result -> assertThat(result.getResponse().getStatus()).isIn(400, 404, 409, 422));
        assertThat(jdbcCountAs(a, "SELECT count(*) FROM campaign_findings WHERE finding_id = '" + b.finding + "'")).isZero();
        // The team filter of the members read names no team of this tenant, so it matches nothing and leaks nothing.
        String page = mvc.perform(get("/api/campaigns/{id}/members", a.campaign).param("teamId", b.team.toString()).param("groupBy", "TEAM")
                .header("Authorization", "Bearer " + a.token)).andReturn().getResponse().getContentAsString();
        assertThat(page).doesNotContain(b.team.toString()).doesNotContain(b.teamName).doesNotContain(b.finding.toString());
    }

    // ===== T12: CVE coverage, lead and coordinator, notifications and ticket batching ==================================

    @Test
    void t12_coverageNeverDiscoversAnotherTenantsTeamsOrFindings() throws Exception {
        for (Side s : List.of(a, b)) {
            Side other = s == a ? b : a;
            JsonNode coverage = json.readTree(body(get("/api/cve-detail/{cve}/ownership-coverage", cve).header("Authorization", "Bearer " + s.token), 200));
            assertThat(coverage.get("buckets")).hasSize(1);
            assertThat(coverage.get("buckets").get(0).get("teamId").asText()).isEqualTo(s.team.toString());
            assertThat(coverage.get("buckets").get(0).get("openFindings").asInt()).as("only this tenant's finding").isEqualTo(1);
            assertThat(coverage.toString()).doesNotContain(other.team.toString());
        }
    }

    @Test
    void t12_aNotificationExportUsingAnotherTenantsPreviewHashIs409AndWritesNoEvidence() throws Exception {
        String hashB = json.readTree(body(post("/api/cve-detail/{cve}/notifications/preview", cve).header("Authorization", "Bearer " + b.token), 200))
                .get("previewHash").asText();
        int evidenceA = jdbcCountAs(a, "SELECT count(*) FROM investigation_action_evidence");
        int evidenceB = jdbcCountAs(b, "SELECT count(*) FROM investigation_action_evidence");

        mvc.perform(post("/api/cve-detail/{cve}/notifications/export", cve).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"previewHash\":\"" + hashB + "\"}").header("Authorization", "Bearer " + a.token))
                .andExpect(status().isConflict());

        assertThat(jdbcCountAs(a, "SELECT count(*) FROM investigation_action_evidence")).isEqualTo(evidenceA);
        assertThat(jdbcCountAs(b, "SELECT count(*) FROM investigation_action_evidence")).isEqualTo(evidenceB);
    }

    @Test
    void t12_aTenantsOwnExportWritesEvidenceOnlyAgainstItsOwnInvestigationAndTeam() throws Exception {
        String hashA = json.readTree(body(post("/api/cve-detail/{cve}/notifications/preview", cve).header("Authorization", "Bearer " + a.token), 200))
                .get("previewHash").asText();
        int evidenceB = jdbcCountAs(b, "SELECT count(*) FROM investigation_action_evidence");

        String exported = body(post("/api/cve-detail/{cve}/notifications/export", cve).contentType(MediaType.APPLICATION_JSON)
                .content("{\"previewHash\":\"" + hashA + "\"}").header("Authorization", "Bearer " + a.token), 200);

        assertThat(exported).doesNotContain(b.teamName).doesNotContain(b.team.toString());
        assertThat(jdbcCountAs(b, "SELECT count(*) FROM investigation_action_evidence")).as("B's evidence is not written by A's export").isEqualTo(evidenceB);
        assertThat(jdbcCountAs(a, "SELECT count(*) FROM investigation_action_evidence WHERE team_id = '" + b.team + "'")).isZero();
        assertThat(jdbcCountAs(a, "SELECT count(*) FROM investigation_action_evidence WHERE investigation_id = " + a.investigation + " AND team_id = '" + a.team + "'"))
                .isGreaterThanOrEqualTo(1);
    }

    @Test
    void t12_ticketPreviewOfAnotherTenantsFindingsDiscoversNeitherFindingNorTeam() throws Exception {
        MvcResult result = mvc.perform(post("/api/tickets/preview").contentType(MediaType.APPLICATION_JSON)
                .content("{\"findingIds\":[\"" + b.finding + "\"]}").header("Authorization", "Bearer " + a.token)).andReturn();
        assertThat(result.getResponse().getContentAsString()).doesNotContain(b.team.toString()).doesNotContain(b.teamName).doesNotContain(b.finding.toString());
        // A CVE-wide preview groups only this tenant's findings by this tenant's teams.
        MvcResult cveWide = mvc.perform(post("/api/tickets/preview").contentType(MediaType.APPLICATION_JSON).content("{\"cveId\":\"" + cve + "\"}")
                .header("Authorization", "Bearer " + a.token)).andReturn();
        assertThat(cveWide.getResponse().getContentAsString()).doesNotContain(b.team.toString()).doesNotContain(b.teamName);
    }

    @Test
    void t12_aiInventoryOwnerTeamFilterNamingAnotherTenantsTeamFindsNothing() throws Exception {
        for (String path : List.of("/api/ai-security/inventory/mcp", "/api/ai-security/inventory/knowledge-data")) {
            MvcResult result = mvc.perform(get(path).param("ownerTeamId", b.team.toString()).header("Authorization", "Bearer " + a.token)).andReturn();
            assertThat(result.getResponse().getContentAsString()).doesNotContain(b.artifact.toString()).doesNotContain(b.team.toString());
        }
    }

    // ===== Not-applicable cases are recorded, never skipped silently ===================================================

    @ParameterizedTest(name = "{0} / {1} is not applicable")
    @CsvSource(delimiter = '|', value = {
            "T7|every Release 3 table and controller|Release 3 adds no support-grant surface; platform support access is resolved by TenantAccessResolutionService before any Release 3 controller runs, and its expiry is proven by the existing support-grant tests",
            "T6|finding_exception_policy, investigation_action_evidence, investigations, campaign_exceptions, AI columns|none of these holds ciphertext or PII; the only Release 3 ciphertext is identity_source.credentials_enc (t06)",
            "T8|tables other than identity_source|only the Entra and Okta sources hold a provider cursor, and neither provider has an inbound callback (pull only); the cursor case is t08",
            "T9|tables other than the Release 2 snapshot columns|only suppression requests and finding events carry owner snapshots; the AI, policy and evidence tables carry none (t09)",
            "T10|tables other than campaign_exceptions|CampaignExceptionExpiryJob is the one worker Release 3 added for exceptions (t04, t10); the finding suppression expiry worker is unchanged Release 2 code",
            "T11|tables other than campaign_findings|the Release 3 change to the ledger is the members q filter only; the ledger foreign keys are Release 2 and asserted in t02 and t11",
            "T12|finding_exception_policy and AI columns|neither is read by the CVE coverage, lead, coordinator, notification or ticket-batching paths"
    })
    void notApplicableCasesStateTheirReason(String test, String subject, String reason) {
        assertThat(test).matches("T(6|7|8|9|10|11|12)");
        assertThat(subject).isNotBlank();
        assertThat(reason.length()).as("a not-applicable case must say why").isGreaterThan(40);
    }

    // ===== fixtures ===================================================================================================

    private Side seed(Tenant tenant, String label) {
        Side s = new Side();
        s.tenant = tenant;
        s.tag = "r3" + label + UUID.randomUUID().toString().substring(0, 6);
        if (!keys.readiness(tenant.getId()).ready()) keys.provision(tenant.getId());
        authority(tenant, "CORE", "CANONICAL");
        authority(tenant, "AI_GRID", "DARK");
        enter(tenant);
        asAdmin();
        s.teamName = "Team " + s.tag;
        s.team = teams.createTeam(s.teamName, null, null, "admin").id();
        s.subject = host("host-" + s.tag);
        claims.recordClaim(new ClaimRequest(s.subject, s.team, null, "SERVICENOW", "SERVICENOW", null, "cmdb:" + s.subject, "v1", "sn",
                Instant.now(), null, null, null, "sn"));
        s.finding = finding(tenant, s);
        s.member = member(tenant, s.tag + "-member");
        s.token = login(adminUser(tenant, s.tag));
        enter(tenant);
        asAdmin();
        SubmitInvestigationRequest submit = new SubmitInvestigationRequest();
        submit.setLeadPrincipalId(s.member);
        submit.setCoordinatingTeamId(s.team);
        s.investigation = investigations.submitInvestigation(tenant.getId(), cve, submit, "admin").getId();
        jdbc.update("""
                INSERT INTO investigation_action_evidence (id, investigation_id, cve_external_id, action_type, team_id, finding_count, payload_hash, actor)
                VALUES (?, ?, ?, 'NOTIFY_EXPORT', ?, 1, 'seed', 'admin')""", UUID.randomUUID(), s.investigation, cve, s.team);
        jdbc.update("INSERT INTO finding_exception_policy (finding_kind, severity, max_days) VALUES ('VULNERABILITY', 'HIGH', 45)");
        s.campaign = campaigns.create(tenant, new CampaignCreateRequest("Isolation " + s.tag, null, List.of(cve), null, null, null, null, false,
                List.of(), List.of(), null, null, null), "admin").summary().id();
        enter(tenant);
        approvedExpiredIn(tenant, s, s.finding);
        s.entraSource = sources.create(new EntraSourceRequest("Entra " + s.tag, GUID, GUID, "s3cret-" + s.tag, null, null, null), "admin").id();
        s.oktaSource = sources.create(new OktaSourceRequest("Okta " + s.tag, "https://acme.okta.com", null, null, "ssws-" + s.tag, null, null, null), "admin").id();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id IN (?, ?)", s.entraSource, s.oktaSource);
        s.artifact = artifact("agent-" + s.tag);
        jdbc.update("INSERT INTO ai_grid_systems (id, stable_key, name, current_revision) VALUES (?, ?, ?, 1)", UUID.randomUUID(), "sys-" + s.tag, "sys-" + s.tag);
        ai.registerArtifacts(100);
        ai.registerSystems(100);
        s.artifactSubject = jdbc.queryForObject("SELECT ownership_subject_id FROM ai_security_artifacts WHERE id = ?", UUID.class, s.artifact);
        s.review = reviews.raise("CONFLICT", "r3-iso-" + s.tag, s.subject, "AI_GRID", Map.of("detail", "AI_EDGE_REJECTED"));
        maintenance.runForTenant(tenant);
        TenantContext.clear();
        SecurityContextHolder.clearContext();
        return s;
    }

    private static boolean failsOrFindsNothing(Supplier<Integer> step) {
        try {
            return step.get() == 0;
        } catch (RuntimeException failedClosed) {
            return true;
        }
    }

    private UUID approvedExpired(Side s) {
        return in(s, () -> {
            asAdmin();
            return approvedExpiredIn(s.tenant, s, s.finding);
        });
    }

    /** An APPROVED campaign exception whose expiry has passed, created through the campaign service and then aged. */
    private UUID approvedExpiredIn(Tenant tenant, Side s, UUID finding) {
        UUID exception = campaigns.addException(tenant, s.campaign,
                new CampaignExceptionRequest(finding, null, "Freeze", "Isolation reason", null, Instant.now().plus(1, ChronoUnit.DAYS)), "analyst").id();
        enter(tenant);
        campaigns.updateExceptionStatus(tenant, s.campaign, exception, new CampaignExceptionStatusUpdateRequest(CampaignExceptionStatus.APPROVED), "approver");
        enter(tenant);
        jdbc.update("UPDATE campaign_exceptions SET status = 'APPROVED', expires_at = now() - interval '1 minute' WHERE id = ?", exception);
        return exception;
    }

    private UUID host(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, id.toString(), name);
        return inventory.subjectForAsset(id).orElseThrow();
    }

    private UUID finding(Tenant tenant, Side s) {
        UUID asset = jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, s.subject);
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, status, original_filename, uploaded_at) VALUES (?, ?, 'CYCLONEDX', 'SUCCESS', 'b.json', now())",
                upload, asset);
        UUID component = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO inventory_components (id, component_status, ecosystem, ingested_at, last_observed_at, package_name, purl, version, asset_id, sbom_upload_id)
                VALUES (?, 'ACTIVE', 'npm', now(), now(), 'pkg', 'pkg:npm/pkg@1.0.0', '1.0.0', ?, ?)""", component, asset, upload);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, component_id, ownership_subject_id, vulnerability_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?, ?)""",
                id, tenant.getId(), "R3-" + id.toString().substring(0, 8), asset, component, s.subject, cveId);
        return id;
    }

    private UUID artifact(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at)
                VALUES (?, 'AWS', ?, 'AGENT', 'bedrock-agent', ?, '111111111111', 'us-east-1', now(), now())""", id, "arn:" + id, name);
        return id;
    }

    /** An active workspace member with a display name: a lead and picker candidate, not a login. */
    private UUID member(Tenant tenant, String displayName) {
        UUID user = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> {
            jdbc.update("""
                    INSERT INTO platform.app_users (id, external_subject, email, display_name, status, platform_owner, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'ACTIVE', false, now(), now())""", user, user + "@example.test", user + "@example.test", displayName);
            jdbc.update("""
                    INSERT INTO platform.tenant_memberships (id, tenant_id, user_id, role, status, created_at, updated_at)
                    VALUES (?, ?, ?, 'SECURITY_ANALYST', 'ACTIVE', now(), now())""", UUID.randomUUID(), tenant.getId(), user);
        });
        enter(tenant);
        return user;
    }

    private AppUser adminUser(Tenant tenant, String tag) {
        AppUser user = new AppUser();
        user.setExternalSubject("admin-" + tag + "-" + UUID.randomUUID() + "@example.test");
        user.setEmail(user.getExternalSubject());
        user.setDisplayName("Admin " + tag);
        user.setPasswordHash(PASSWORD_HASH);
        user.setPasswordSetAt(Instant.now());
        user.setStatus("ACTIVE");
        user.setPlatformOwner(false);
        AppUser saved = users.save(user);
        TenantMembership membership = new TenantMembership();
        membership.setUser(saved);
        membership.setTenant(tenant);
        membership.setRole("TENANT_ADMIN");
        membership.setStatus("ACTIVE");
        memberships.save(membership);
        return saved;
    }

    private String login(AppUser user) {
        try {
            MvcResult result = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                    .content(json.writeValueAsString(Map.of("email", user.getEmail(), "password", PASSWORD)))).andExpect(status().isOk()).andReturn();
            return com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$.token");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void authority(Tenant tenant, String domain, String state) {
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", tenant.getId(), domain, state));
    }

    private void asAdmin() {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("admin", "n/a",
                List.of(new SimpleGrantedAuthority("ROLE_TENANT_ADMIN"))));
    }

    private void enter(Tenant tenant) {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }

    private <T> T in(Side s, Supplier<T> work) {
        enter(s.tenant);
        try {
            return work.get();
        } finally {
            TenantContext.clear();
        }
    }

    // ===== assertions and plumbing ====================================================================================

    private void assertFkRejected(String sql, Object... args) {
        assertThatThrownBy(() -> jdbc.update(sql, args)).as(sql).isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
    }

    private void notFound(MockHttpServletRequestBuilder request) throws Exception {
        mvc.perform(request).andExpect(status().isNotFound());
    }

    private String body(MockHttpServletRequestBuilder request, int expected) throws Exception {
        MvcResult result = mvc.perform(request).andReturn();
        assertThat(result.getResponse().getStatus()).as(result.getRequest().getRequestURI() + " " + result.getResponse().getContentAsString()).isEqualTo(expected);
        return result.getResponse().getContentAsString();
    }

    private String jdbcString(String sql, Object... args) {
        return TenantContext.runAsPlatform(() -> jdbc.queryForObject(sql, String.class, args));
    }

    private String jdbcAs(Side s, String sql, Object... args) {
        return in(s, () -> {
            List<String> rows = jdbc.queryForList(sql, String.class, args);
            return rows.isEmpty() ? null : rows.get(0);
        });
    }

    private int jdbcCountAs(Side s, String sql) {
        return in(s, () -> jdbc.queryForObject(sql, Integer.class));
    }

    private boolean catalogBoolean(Side s, String table, String expression) {
        return Boolean.TRUE.equals(TenantContext.runAsPlatform(() -> jdbc.queryForObject(
                "SELECT " + expression + " FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ? AND c.relname = ?",
                Boolean.class, s.tenant.getSchemaName(), table)));
    }

    private int policyCount(Side s, String table) {
        Integer n = TenantContext.runAsPlatform(() -> jdbc.queryForObject(
                "SELECT count(*) FROM pg_policies WHERE schemaname = ? AND tablename = ?", Integer.class, s.tenant.getSchemaName(), table));
        return n == null ? 0 : n;
    }

    private Connection runtimeConnection() throws SQLException {
        Connection c = DriverManager.getConnection(DATABASE.url(), DATABASE.username(), DATABASE.password());
        try (Statement st = c.createStatement()) {
            st.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + RLS_ROLE + "') THEN CREATE ROLE " + RLS_ROLE + "; END IF; END $$");
            st.execute("GRANT USAGE ON SCHEMA platform, " + a.tenant.getSchemaName() + ", " + b.tenant.getSchemaName() + " TO " + RLS_ROLE);
            st.execute("GRANT SELECT, REFERENCES ON ALL TABLES IN SCHEMA platform TO " + RLS_ROLE);
            for (Side s : List.of(a, b)) {
                st.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + s.tenant.getSchemaName() + " TO " + RLS_ROLE);
            }
        }
        return c;
    }

    private void setTenant(Connection c, UUID tenantId) throws SQLException {
        try (PreparedStatement st = c.prepareStatement("SELECT set_config('app.current_tenant_id', ?, FALSE)")) {
            st.setString(1, tenantId.toString());
            st.execute();
        }
    }

    private int count(Connection c, Side schemaOwner, String table) throws SQLException {
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery("SELECT count(*) FROM " + schemaOwner.tenant.getSchemaName() + "." + table)) {
            rs.next();
            return rs.getInt(1);
        }
    }
}
