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
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import org.springframework.jdbc.core.JdbcTemplate;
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
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private JdbcTemplate jdbc;

    @ParameterizedTest(name = "{0} reads coverage")
    @ValueSource(strings = {"TENANT_ADMIN", "SECURITY_ANALYST", "READ_ONLY_AUDITOR", "INVENTORY_ADMIN"})
    void coverageIsOpenToAdminAnalystAndAuditorOnly(String role) throws Exception {
        int status = mvc.perform(get("/api/cve-detail/CVE-2099-0001/ownership-coverage").header("Authorization", "Bearer " + token(role)))
                .andReturn().getResponse().getStatus();
        // Readers pass authorization and reach the service, which answers 404 for a CVE this tenant does not know.
        assertThat(status).as(role).isEqualTo(READERS.contains(role) ? 404 : 403);
    }

    @ParameterizedTest(name = "{0} gets 200 and the coverage shape")
    @ValueSource(strings = {"TENANT_ADMIN", "SECURITY_ANALYST", "READ_ONLY_AUDITOR"})
    void permittedRolesGetTheCoverageBody(String role) throws Exception {
        String cve = seedFinding();
        MvcResult result = mvc.perform(get("/api/cve-detail/" + cve + "/ownership-coverage").header("Authorization", "Bearer " + token(role)))
                .andExpect(status().isOk()).andReturn();
        com.fasterxml.jackson.databind.JsonNode body = json.readTree(result.getResponse().getContentAsString());
        assertThat(body.get("cveId").asText()).isEqualTo(cve);
        assertThat(body.get("canonical").asBoolean()).as("no read wave is on in this IT, so the domain is pending migration").isFalse();
        assertThat(body.get("staleCount").asInt()).isZero();
        assertThat(body.get("buckets")).hasSize(1);
        com.fasterxml.jackson.databind.JsonNode bucket = body.get("buckets").get(0);
        assertThat(bucket.get("bucket").asText()).isEqualTo("PENDING_MIGRATION");
        assertThat(bucket.get("assets").asInt()).isEqualTo(1);
        assertThat(bucket.get("openFindings").asInt()).isEqualTo(1);
        assertThat(bucket.path("teamId").isNull() || bucket.path("teamId").isMissingNode()).as("a pending-migration bucket has no team").isTrue();
        assertThat(bucket.get("exceptionStates").isObject()).isTrue();
    }

    private String seedFinding() {
        Tenant tenant = tenantService.getDefaultTenant();
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            Vulnerability v = new Vulnerability();
            v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
            v.setSource(VulnerabilitySource.NVD);
            v.setTitle("Coverage controller test CVE");
            v.setDescriptionSnippet("test");
            v.setSeverity("HIGH");
            v.setCvssScore(8.5);
            v.setPublishedAt(Instant.now());
            v.setLastModifiedAt(Instant.now());
            Vulnerability saved = vulnerabilities.save(v);
            UUID asset = UUID.randomUUID();
            jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                    asset, asset.toString(), asset.toString());
            UUID id = UUID.randomUUID();
            jdbc.update("""
                    INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                        finding_kind, asset_id, vulnerability_id, owner_group)
                    VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, 'Legacy Group')""",
                    id, tenant.getId(), "K-" + id.toString().substring(0, 8), asset, saved.getId());
            return saved.getExternalId();
        } finally {
            TenantContext.clear();
        }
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
