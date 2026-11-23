package com.prototype.vulnwatch.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** Release 3 C2 authorization-matrix row: the coverage read is open to the auditor; analyst-only actions stay closed to it. */
@PostgresControllerIntegrationTest
class CveOwnershipCoverageAuthorizationPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("cve_coverage_authz");
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));
    private static final Set<String> READERS = Set.of("TENANT_ADMIN", "SECURITY_ANALYST", "READ_ONLY_AUDITOR");
    private static final Map<String, String> TOKENS = new ConcurrentHashMap<>();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("APP_JWT_HMAC_SECRET", () -> "cve-coverage-authz-regression-secret-32-bytes");
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenantService;

    @ParameterizedTest(name = "{0} reads coverage")
    @ValueSource(strings = {"TENANT_ADMIN", "SECURITY_ANALYST", "READ_ONLY_AUDITOR", "INVENTORY_ADMIN"})
    void coverageIsOpenToAdminAnalystAndAuditorOnly(String role) throws Exception {
        int status = mvc.perform(get("/api/cve-detail/CVE-2099-0001/ownership-coverage").header("Authorization", "Bearer " + token(role)))
                .andReturn().getResponse().getStatus();
        // Readers pass authorization and reach the service, which answers 404 for a CVE this tenant does not know.
        assertThat(status).as(role).isEqualTo(READERS.contains(role) ? 404 : 403);
    }

    @ParameterizedTest(name = "{0} analyst-only action")
    @ValueSource(strings = {"READ_ONLY_AUDITOR", "INVENTORY_ADMIN"})
    void auditorCanReadAnalystOnlyActionsDenied(String role) throws Exception {
        int status = mvc.perform(post("/api/cve-detail/CVE-2099-0001/suppress").contentType(MediaType.APPLICATION_JSON).content("{}")
                .header("Authorization", "Bearer " + token(role))).andReturn().getResponse().getStatus();
        assertThat(status).as(role).isEqualTo(403);
        int read = mvc.perform(get("/api/cve-detail/CVE-2099-0001/ownership-coverage").header("Authorization", "Bearer " + token("READ_ONLY_AUDITOR")))
                .andReturn().getResponse().getStatus();
        assertThat(read).as("auditor read").isNotIn(401, 403);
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
