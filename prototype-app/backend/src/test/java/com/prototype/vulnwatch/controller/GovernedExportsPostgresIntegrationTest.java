package com.prototype.vulnwatch.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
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
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** Release 3 F5: the governed CVE report export and the ownership dashboard endpoints, through the real filter chain. */
@PostgresControllerIntegrationTest
class GovernedExportsPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("governed_exports");
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("APP_JWT_HMAC_SECRET", () -> "governed-export-regression-secret-32-bytes");
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenantService;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private JdbcTemplate jdbc;

    @Test
    void cveReportExportAudited() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        keys.provision(tenant.getId());
        String cve = cve(tenant);
        String token = login(member("TENANT_ADMIN", tenant));
        int before = auditRows(tenant, cve);

        MvcResult result = mvc.perform(post("/api/cve-detail/{cve}/export", cve).header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON).content("{\"format\":\"text\",\"reason\":\"quarterly review\"}"))
                .andExpect(status().isOk()).andReturn();

        String content = com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$.content");
        assertThat(content.lines().findFirst().orElseThrow())
                .matches("Exported by \\S+ at \\S+ for tenant " + tenant.getSlug() + "; reason: quarterly review");
        assertThat(content).contains("CVE Report: " + cve);
        assertThat(auditRows(tenant, cve)).isEqualTo(before + 1);
        String details = audit(tenant, cve);
        assertThat(details).contains("\"format\": \"text\"").contains("\"rowCount\": 1").doesNotContain("quarterly review");
    }

    @Test
    void jsonReportCarriesTheWatermarkAsAField() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        keys.provision(tenant.getId());
        String cve = cve(tenant);
        String token = login(member("SECURITY_ANALYST", tenant));

        MvcResult result = mvc.perform(post("/api/cve-detail/{cve}/export", cve).header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON).content("{\"format\":\"json\"}")).andExpect(status().isOk()).andReturn();

        String content = com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$.content");
        assertThat(json.readTree(content).get("watermark").asText()).startsWith("Exported by ").contains("reason: none");
    }

    @Test
    void reportExportIsDeniedToRolesOutsideTheExportSetAndWritesNoAudit() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        keys.provision(tenant.getId());
        String cve = cve(tenant);
        String token = login(member("INVENTORY_ADMIN", tenant));
        int before = auditRows(tenant, cve);

        mvc.perform(post("/api/cve-detail/{cve}/export", cve).header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON).content("{\"format\":\"text\"}")).andExpect(status().isForbidden());

        assertThat(auditRows(tenant, cve)).isEqualTo(before);
    }

    @Test
    void exceptionsByTeamIsGuardedAndReadable() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        keys.provision(tenant.getId());
        mvc.perform(get("/api/ownership/exceptions-by-team")).andExpect(status().is4xxClientError());
        String token = login(member("READ_ONLY_AUDITOR", tenant));
        MvcResult result = mvc.perform(get("/api/ownership/exceptions-by-team").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk()).andReturn();
        com.fasterxml.jackson.databind.JsonNode body = json.readTree(result.getResponse().getContentAsString());
        assertThat(body.has("rows")).isTrue();
        assertThat(body.has("authorityState")).isFalse();
    }

    @Test
    void coverageAcceptsEveryConsumerAndSegmentsAndRejectsUnknownValues() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        keys.provision(tenant.getId());
        String token = login(member("SECURITY_ANALYST", tenant));
        for (String consumer : new String[] {"INVENTORY", "FINDINGS", "CAMPAIGNS", "TICKETS", "AI", "campaigns"}) {
            mvc.perform(get("/api/ownership/coverage").param("consumer", consumer).header("Authorization", "Bearer " + token))
                    .andExpect(status().isOk());
        }
        mvc.perform(get("/api/ownership/coverage").param("consumer", "INVENTORY").param("subjectType", "HOST").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
        mvc.perform(get("/api/ownership/coverage").param("consumer", "FINDINGS").param("findingKind", "CRYPTO").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
        mvc.perform(get("/api/ownership/coverage").param("consumer", "NOPE").header("Authorization", "Bearer " + token)).andExpect(status().isBadRequest());
        mvc.perform(get("/api/ownership/coverage").param("subjectType", "host; drop").header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/ownership/coverage").param("findingKind", "NOPE").header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest());
    }

    private String cve(Tenant tenant) {
        String external = "CVE-2099-" + UUID.randomUUID().toString().substring(0, 6);
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            Vulnerability v = new Vulnerability();
            v.setExternalId(external);
            v.setSource(VulnerabilitySource.NVD);
            v.setTitle("Export test CVE");
            v.setDescriptionSnippet("=cmd|' /C calc'!A0");
            v.setSeverity("HIGH");
            v.setCvssScore(8.0);
            v.setPublishedAt(Instant.now());
            v.setLastModifiedAt(Instant.now());
            vulnerabilities.save(v);
        } finally {
            TenantContext.clear();
        }
        return external;
    }

    private int auditRows(Tenant tenant, String cve) {
        return inTenant(tenant, () -> jdbc.queryForObject(
                "SELECT count(*) FROM audit_events WHERE action = 'cve_detail.report.exported' AND target_id = ?", Integer.class, cve));
    }

    private String audit(Tenant tenant, String cve) {
        return inTenant(tenant, () -> jdbc.queryForObject(
                "SELECT details_json::text FROM audit_events WHERE action = 'cve_detail.report.exported' AND target_id = ? ORDER BY occurred_at DESC LIMIT 1",
                String.class, cve));
    }

    private <T> T inTenant(Tenant tenant, java.util.function.Supplier<T> work) {
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            return work.get();
        } finally {
            TenantContext.clear();
        }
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

    private String login(AppUser user) throws Exception {
        MvcResult result = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", user.getEmail(), "password", PASSWORD)))).andExpect(status().isOk()).andReturn();
        return com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$.token");
    }
}
