package com.prototype.vulnwatch.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** Release 3 F8 through the real filter chain: the workflow and bulk endpoints with a principal assignee and a canonical owner group. */
@PostgresControllerIntegrationTest
class FindingAssigneeControllerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("finding_assignee_http");
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("APP_JWT_HMAC_SECRET", () -> "finding-assignee-regression-secret-32-bytes");
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
        registry.add("app.ownership.read-waves.findings", () -> "*");
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;

    @BeforeEach
    void setUp() {
        tenant = tenantService.getDefaultTenant();
        keys.provision(tenant.getId());
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", tenant.getId()));
    }

    @AfterEach
    void clear() {
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void workflowAssignsAnActiveMemberAndRefusesOthers() throws Exception {
        String admin = login(member("TENANT_ADMIN", tenant));
        UUID colleague = member("SECURITY_ANALYST", tenant).getId();
        UUID outsider = member("SECURITY_ANALYST", otherTenant()).getId();
        UUID finding = finding("VULNERABILITY");

        mvc.perform(put("/api/findings/{id}/workflow", finding).header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("assigneePrincipalId", colleague, "actor", "admin"))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.assigneePrincipalId").value(colleague.toString()));
        // A principal of another tenant is not found, and the previous assignee is kept.
        mvc.perform(put("/api/findings/{id}/workflow", finding).header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("assigneePrincipalId", outsider)))).andExpect(status().isNotFound());
        assertThat(inTenant(() -> jdbc.queryForObject("SELECT assignee_principal_id FROM findings WHERE id = ?", UUID.class, finding))).isEqualTo(colleague);
    }

    @Test
    void workflowDeniesRolesOutsideTheWorkflowSet() throws Exception {
        String auditor = login(member("READ_ONLY_AUDITOR", tenant));
        UUID colleague = member("SECURITY_ANALYST", tenant).getId();
        UUID finding = finding("VULNERABILITY");

        mvc.perform(put("/api/findings/{id}/workflow", finding).header("Authorization", "Bearer " + auditor).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("assigneePrincipalId", colleague)))).andExpect(status().isForbidden());
        mvc.perform(post("/api/findings/bulk-workflow").header("Authorization", "Bearer " + auditor).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("findingIds", List.of(finding), "assigneePrincipalId", colleague)))).andExpect(status().isForbidden());
        assertThat(inTenant(() -> jdbc.queryForObject("SELECT assignee_principal_id FROM findings WHERE id = ?", UUID.class, finding))).isNull();
    }

    @Test
    void ownerGroupOnACanonicalFindingIs409AndBulkReportsTheRefusedRow() throws Exception {
        String admin = login(member("TENANT_ADMIN", tenant));
        UUID canonical = finding("VULNERABILITY");
        UUID legacy = finding("AI_POSTURE");

        mvc.perform(put("/api/findings/{id}/workflow", canonical).header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("ownerGroup", "Security Operations")))).andExpect(status().isConflict());

        MvcResult result = mvc.perform(post("/api/findings/bulk-workflow").header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("findingIds", List.of(canonical, legacy), "ownerGroup", "Security Operations"))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.updated").value(1)).andExpect(jsonPath("$.failed").value(1))
                .andExpect(jsonPath("$.rejected[0].findingId").value(canonical.toString())).andExpect(jsonPath("$.rejected[0].status").value(409)).andReturn();
        assertThat(result.getResponse().getContentAsString()).doesNotContain("Security Operations");
        assertThat(inTenant(() -> jdbc.queryForObject("SELECT owner_group FROM findings WHERE id = ?", String.class, canonical))).isNull();
        assertThat(inTenant(() -> jdbc.queryForObject("SELECT owner_group FROM findings WHERE id = ?", String.class, legacy))).isEqualTo("Security Operations");
    }

    private UUID finding(String kind) {
        UUID id = UUID.randomUUID();
        String external = "CVE-2099-" + UUID.randomUUID().toString().substring(0, 6);
        inTenant(() -> {
            Vulnerability v = new Vulnerability();
            v.setExternalId(external);
            v.setSource(VulnerabilitySource.NVD);
            v.setTitle("Assignee test CVE");
            v.setDescriptionSnippet("test");
            v.setSeverity("HIGH");
            v.setCvssScore(7.0);
            v.setPublishedAt(Instant.now());
            v.setLastModifiedAt(Instant.now());
            UUID vulnerability = vulnerabilities.save(v).getId();
            UUID assetId = UUID.randomUUID();
            jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                    assetId, assetId.toString(), "h-" + assetId.toString().substring(0, 6));
            UUID subject = jdbc.queryForObject("SELECT ownership_subject_id FROM assets WHERE id = ?", UUID.class, assetId);
            jdbc.update("""
                    INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                        finding_kind, asset_id, ownership_subject_id, vulnerability_id)
                    VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', ?, ?, ?, ?)""",
                    id, tenant.getId(), "H-" + id.toString().substring(0, 8), kind, assetId, subject, vulnerability);
            return null;
        });
        return id;
    }

    private Tenant otherTenant() {
        String slug = "asg-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        return tenantService.resolveTenantUuid(created.getId());
    }

    private <T> T inTenant(java.util.function.Supplier<T> work) {
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            return work.get();
        } finally {
            TenantContext.clear();
        }
    }

    private AppUser member(String role, Tenant in) {
        AppUser user = new AppUser();
        user.setExternalSubject(role.toLowerCase() + "-" + UUID.randomUUID() + "@example.test");
        user.setEmail(user.getExternalSubject());
        user.setDisplayName(role);
        user.setPasswordHash(PASSWORD_HASH);
        user.setPasswordSetAt(Instant.now());
        user.setStatus("ACTIVE");
        user.setPlatformOwner(false);
        AppUser saved = users.save(user);
        TenantMembership membership = new TenantMembership();
        membership.setUser(saved);
        membership.setTenant(in);
        membership.setRole(role);
        membership.setStatus("ACTIVE");
        memberships.save(membership);
        return saved;
    }

    private String login(AppUser user) throws Exception {
        MvcResult result = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", user.getEmail(), "password", PASSWORD)))).andExpect(status().isOk()).andReturn();
        return com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$.token");
    }
}
