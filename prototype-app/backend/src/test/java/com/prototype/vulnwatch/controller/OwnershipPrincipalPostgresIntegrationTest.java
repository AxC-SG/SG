package com.prototype.vulnwatch.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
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
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** Release 3 C5: the principal picker read lists active workspace members by display name only. */
@PostgresControllerIntegrationTest
class OwnershipPrincipalPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_principals");
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));
    private static final Map<String, String> TOKENS = new ConcurrentHashMap<>();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("APP_JWT_HMAC_SECRET", () -> "ownership-principals-regression-secret-32-bytes");
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenantService;

    @ParameterizedTest(name = "{0} lists active members")
    @ValueSource(strings = {"TENANT_ADMIN", "SECURITY_ANALYST", "INVENTORY_ADMIN"})
    void allowedRoleListsOnlyActiveMembersWithoutEmail(String role) throws Exception {
        String tag = "Pick" + UUID.randomUUID().toString().substring(0, 6);
        AppUser active = seed(tag + " Active", "ANALYST", "ACTIVE", "ACTIVE", tenantService.getDefaultTenant());
        seed(tag + " Suspended", "ANALYST", "SUSPENDED", "ACTIVE", tenantService.getDefaultTenant());
        seed(tag + " Disabled", "ANALYST", "ACTIVE", "DISABLED", tenantService.getDefaultTenant());
        MvcResult result = mvc.perform(get("/api/ownership/principals").param("q", tag).header("Authorization", "Bearer " + token(role)))
                .andExpect(status().isOk()).andReturn();
        String body = result.getResponse().getContentAsString();
        JsonNode rows = json.readTree(body);
        assertThat(rows).hasSize(1);
        assertThat(rows.get(0).get("id").asText()).isEqualTo(active.getId().toString());
        assertThat(rows.get(0).get("displayName").asText()).isEqualTo(tag + " Active");
        assertThat(rows.get(0).size()).as("id and displayName only").isEqualTo(2);
        assertThat(body).doesNotContain("@example.test");
    }

    @ParameterizedTest(name = "{0} is denied")
    @ValueSource(strings = {"READ_ONLY_AUDITOR"})
    void deniedRolesGet403(String role) throws Exception {
        mvc.perform(get("/api/ownership/principals").header("Authorization", "Bearer " + token(role))).andExpect(status().isForbidden());
        mvc.perform(get("/api/ownership/principals/{id}", UUID.randomUUID()).header("Authorization", "Bearer " + token(role)))
                .andExpect(status().isForbidden());
    }

    @Test
    void lookupResolvesActiveMemberAndHidesEverythingElse() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        AppUser active = seed("Lookup Active", "SECURITY_ANALYST", "ACTIVE", "ACTIVE", tenant);
        AppUser inactive = seed("Lookup Inactive", "SECURITY_ANALYST", "SUSPENDED", "ACTIVE", tenant);
        String admin = token("TENANT_ADMIN");
        mvc.perform(get("/api/ownership/principals/{id}", active.getId()).header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk());
        mvc.perform(get("/api/ownership/principals/{id}", inactive.getId()).header("Authorization", "Bearer " + admin))
                .andExpect(status().isNotFound());
        mvc.perform(get("/api/ownership/principals/{id}", UUID.randomUUID()).header("Authorization", "Bearer " + admin))
                .andExpect(status().isNotFound());
    }

    @Test
    void principalOfAnotherTenantIsNotFoundAndNotListed() throws Exception {
        String slug = "principals-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant other = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        String tag = "Foreign" + UUID.randomUUID().toString().substring(0, 6);
        AppUser foreign = seed(tag, "TENANT_ADMIN", "ACTIVE", "ACTIVE", other);
        String admin = token("TENANT_ADMIN");
        mvc.perform(get("/api/ownership/principals/{id}", foreign.getId()).header("Authorization", "Bearer " + admin))
                .andExpect(status().isNotFound());
        String body = mvc.perform(get("/api/ownership/principals").param("q", tag).header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(json.readTree(body)).isEmpty();
    }

    @Test
    void missingDisplayNameFallsBackToNonPiiLabel() throws Exception {
        AppUser nameless = seed(null, "SECURITY_ANALYST", "ACTIVE", "ACTIVE", tenantService.getDefaultTenant());
        String body = mvc.perform(get("/api/ownership/principals/{id}", nameless.getId()).header("Authorization", "Bearer " + token("TENANT_ADMIN")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(json.readTree(body).get("displayName").asText()).isEqualTo("Unnamed user");
        assertThat(body).doesNotContain("@example.test");
    }

    @Test
    void wildcardCharactersInTheQueryAreLiteral() throws Exception {
        String tag = "Wild" + UUID.randomUUID().toString().substring(0, 6);
        seed(tag + "AB", "SECURITY_ANALYST", "ACTIVE", "ACTIVE", tenantService.getDefaultTenant());
        String body = mvc.perform(get("/api/ownership/principals").param("q", tag + "%").header("Authorization", "Bearer " + token("TENANT_ADMIN")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(json.readTree(body)).isEmpty();
    }

    @Test
    void limitIsCappedAndOverlongQueryRejected() throws Exception {
        String admin = token("TENANT_ADMIN");
        String tag = "Cap" + UUID.randomUUID().toString().substring(0, 6);
        for (int i = 0; i < 27; i++) seed(tag + String.format("%02d", i), "SECURITY_ANALYST", "ACTIVE", "ACTIVE", tenantService.getDefaultTenant());
        String body = mvc.perform(get("/api/ownership/principals").param("q", tag).param("limit", "1000").header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(json.readTree(body).size()).as("27 members match; the cap is 25").isEqualTo(25);
        String one = mvc.perform(get("/api/ownership/principals").param("q", tag).param("limit", "3").header("Authorization", "Bearer " + admin))
                .andReturn().getResponse().getContentAsString();
        assertThat(json.readTree(one)).hasSize(3);
        mvc.perform(get("/api/ownership/principals").param("q", "x".repeat(101)).header("Authorization", "Bearer " + admin))
                .andExpect(status().isBadRequest());
    }

    private String token(String role) {
        return TOKENS.computeIfAbsent(role, r -> login(seed(r, r, "ACTIVE", "ACTIVE", tenantService.getDefaultTenant())));
    }

    private AppUser seed(String displayName, String role, String membershipStatus, String userStatus, Tenant tenant) {
        AppUser user = new AppUser();
        user.setExternalSubject(role.toLowerCase() + "-" + UUID.randomUUID() + "@example.test");
        user.setEmail(user.getExternalSubject());
        user.setDisplayName(displayName);
        user.setPasswordHash(PASSWORD_HASH);
        user.setPasswordSetAt(Instant.now());
        user.setStatus(userStatus);
        user.setPlatformOwner(false);
        AppUser saved = users.save(user);
        TenantMembership membership = new TenantMembership();
        membership.setUser(saved);
        membership.setTenant(tenant);
        membership.setRole(role);
        membership.setStatus(membershipStatus);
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
