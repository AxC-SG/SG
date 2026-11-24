package com.prototype.vulnwatch.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** Release 3 C3 authorization-matrix row: notification preview and export are TENANT_ADMIN and SECURITY_ANALYST only (MVP §5). */
@PostgresControllerIntegrationTest
class CveNotificationAuthorizationPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("cve_notification_authz");
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));
    private static final Set<String> EXPORTERS = Set.of("TENANT_ADMIN", "SECURITY_ANALYST");
    private static final Map<String, String> TOKENS = new ConcurrentHashMap<>();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("APP_JWT_HMAC_SECRET", () -> "cve-notification-authz-regression-secret-32b");
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
        registry.add("app.ownership.read-waves.campaigns", () -> "*");
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenantService;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private JdbcTemplate jdbc;

    @BeforeEach
    void canonical() {
        UUID tenant = tenantService.getDefaultTenant().getId();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", tenant));
    }

    @AfterEach
    void legacy() {
        UUID tenant = tenantService.getDefaultTenant().getId();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant));
    }

    @ParameterizedTest(name = "{0} preview and export")
    @ValueSource(strings = {"TENANT_ADMIN", "SECURITY_ANALYST", "READ_ONLY_AUDITOR", "INVENTORY_ADMIN"})
    void onlyAdminAndAnalystReachNotifications(String role) throws Exception {
        int preview = mvc.perform(post("/api/cve-detail/CVE-2099-NOSUCH/notifications/preview").header("Authorization", "Bearer " + token(role)))
                .andReturn().getResponse().getStatus();
        int export = mvc.perform(post("/api/cve-detail/CVE-2099-NOSUCH/notifications/export").contentType(MediaType.APPLICATION_JSON)
                .content("{\"previewHash\":\"x\"}").header("Authorization", "Bearer " + token(role))).andReturn().getResponse().getStatus();
        int expected = EXPORTERS.contains(role) ? 404 : 403;
        assertThat(preview).as(role + " preview").isEqualTo(expected);
        assertThat(export).as(role + " export").isEqualTo(expected);
    }

    @ParameterizedTest(name = "{0} gets the preview shape")
    @ValueSource(strings = {"TENANT_ADMIN", "SECURITY_ANALYST"})
    void permittedRolesGetThePreviewAndAnEmptyExportIs409(String role) throws Exception {
        String cve = seedCve();
        MvcResult result = mvc.perform(post("/api/cve-detail/" + cve + "/notifications/preview").header("Authorization", "Bearer " + token(role)))
                .andExpect(status().isOk()).andReturn();
        JsonNode body = json.readTree(result.getResponse().getContentAsString());
        assertThat(body.get("recipients").isArray()).isTrue();
        assertThat(body.get("recipients")).isEmpty();
        assertThat(body.get("excludedUnowned").asInt()).isZero();
        assertThat(body.get("excludedConflict").asInt()).isZero();
        assertThat(body.get("teamsWithoutChannel")).isEmpty();
        String hash = body.get("previewHash").asText();
        assertThat(hash).hasSize(64);

        int export = mvc.perform(post("/api/cve-detail/" + cve + "/notifications/export").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("previewHash", hash))).header("Authorization", "Bearer " + token(role)))
                .andReturn().getResponse().getStatus();
        assertThat(export).as("nothing to export").isEqualTo(409);
    }

    private String seedCve() {
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Notification controller test CVE");
        v.setDescriptionSnippet("test");
        v.setSeverity("HIGH");
        v.setCvssScore(8.5);
        v.setPublishedAt(Instant.now());
        v.setLastModifiedAt(Instant.now());
        return vulnerabilities.save(v).getExternalId();
    }

    private String token(String role) {
        return TOKENS.computeIfAbsent(role, r -> login(member(r, tenantService.getDefaultTenant())));
    }

    private AppUser member(String role, Tenant tenant) {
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
        membership.setTenant(tenant);
        membership.setRole(role);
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
}
