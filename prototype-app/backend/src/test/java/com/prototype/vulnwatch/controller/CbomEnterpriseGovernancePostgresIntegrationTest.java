package com.prototype.vulnwatch.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.cbom.CbomAssessmentWorkerService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Milestone 5 enterprise governance with real JWT tenant members and a real ingest key: the
 * single-job CI gate token, environment gate policies, rule activation by a direct tenant admin
 * with the richer preview, PQC migration campaigns and portfolio rollups.
 */
@PostgresControllerIntegrationTest
class CbomEnterpriseGovernancePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("cbom_enterprise");
    private static final String JWT_SECRET = "cbom-enterprise-regression-secret-32-bytes";
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));
    private static final String SERIAL = "urn:uuid:5c1b7a52-3f0e-4d7b-9a1e-0b6c2d4e8f11";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("APP_JWT_HMAC_SECRET", () -> JWT_SECRET);
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenantService;
    @Autowired private CbomAssessmentWorkerService worker;
    @Autowired private FindingDeltaQueueService deltaQueue;

    @Test
    void ciGateTokenReadsOnlyItsOwnDocumentUnderTheEnvironmentPolicy() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String analyst = tokenFor("SECURITY_ANALYST");
        String key = json(mockMvc.perform(post("/api/bom/ingest-keys").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"ci\"}")).andExpect(status().isCreated()).andReturn())
                .path("token").asText();

        mockMvc.perform(put("/api/bom/cbom/governance/gate-policies/production").header("Authorization", "Bearer " + analyst)
                .contentType(MediaType.APPLICATION_JSON).content("{\"failOnSeverities\":[\"CRITICAL\"]}")).andExpect(status().isForbidden());
        JsonNode policy = json(mockMvc.perform(put("/api/bom/cbom/governance/gate-policies/production").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"failOnSeverities\":[\"CRITICAL\"],\"minimumCompleteness\":0.5}"))
                .andExpect(status().isOk()).andReturn());
        assertEquals(List.of("CRITICAL"), objectMapper.convertValue(policy.path("failOnSeverities"), List.class));
        mockMvc.perform(put("/api/bom/cbom/governance/gate-policies/production").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"failOnSeverities\":[\"HIGH\"],\"version\":42}")).andExpect(status().isConflict());
        mockMvc.perform(get("/api/bom/cbom/governance/gate-policies").header("Authorization", "Bearer " + key)).andExpect(status().isForbidden());

        mockMvc.perform(push(key, "?bomType=CBOM&environment=Prod%20Env", "gate-" + UUID.randomUUID())).andExpect(status().isBadRequest());
        JsonNode pushed = json(mockMvc.perform(push(key, "?bomType=CBOM&environment=production&pipeline=release", "gate-" + UUID.randomUUID()))
                .andExpect(status().is2xxSuccessful()).andReturn());
        String bomId = pushed.path("bomId").asText();
        String gateToken = pushed.path("gateToken").asText();
        assertTrue(gateToken.startsWith("sgg_"));
        assertEquals("production", pushed.path("gateEnvironment").asText());

        JsonNode plain = pollStatus(key, bomId, null);
        assertTrue(plain.path("gate").isMissingNode() || plain.path("gate").isNull(), "the ingest key alone sees no gate result");
        assertEquals("PENDING", pollStatus(key, bomId, gateToken).path("gate").path("state").asText());

        awaitAssessment(admin, bomId);
        JsonNode gate = pollStatus(key, bomId, gateToken).path("gate");
        assertTrue(List.of("PASS", "FAIL").contains(gate.path("state").asText()), gate.toString());
        assertEquals("FAIL".equals(gate.path("state").asText()), gate.path("reasons").size() > 0);
        assertTrue(gate.path("rulePackageDigest").asText().startsWith("sha256:"));

        String other = json(mockMvc.perform(push(key, "?bomType=CBOM", "gate-" + UUID.randomUUID())).andExpect(status().is2xxSuccessful()).andReturn())
                .path("bomId").asText();
        mockMvc.perform(get("/api/bom/ingest/" + other + "/status").header("Authorization", "Bearer " + key)
                .header("X-Scout-Gate-Token", gateToken)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/bom/ingest/" + bomId + "/status").header("Authorization", "Bearer " + key)
                .header("X-Scout-Gate-Token", "sgg_not-a-token")).andExpect(status().isForbidden());
        assertEquals(0L, (long) inTenant(() -> jdbc.queryForObject(
                "select count(*) from cbom_gate_tokens where token_hash = ?", Long.class, gateToken)), "tokens are stored hashed");
    }

    @Test
    void directTenantAdminActivatesRulesWithARuleAndParameterDiffAndHistory() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String draft = "{\"versionPolicy\":\"PINNED\",\"pinnedVersion\":\"2.0.0\",\"parameters\":{\"minimumRsaBits\":3072},\"reason\":\"raise baseline\"}";
        JsonNode preview = json(mockMvc.perform(post("/api/bom/cbom/governance/rules/preview").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content(draft)).andExpect(status().isOk()).andReturn());
        assertEquals("2.0.0", preview.path("toVersion").asText());
        assertEquals(2048, preview.path("changedParameters").path("minimumRsaBits").get(0).asInt());
        assertEquals(3072, preview.path("changedParameters").path("minimumRsaBits").get(1).asInt());
        assertEquals(0, preview.path("addedRules").size());

        // An existing CBOM with an RSA-2048 key: compliant under the default 2048-bit minimum.
        String bomId = json(mockMvc.perform(push(admin, "?bomType=CBOM", "rules-" + UUID.randomUUID())).andExpect(status().is2xxSuccessful()).andReturn())
                .path("bomId").asText();
        inTenant(() -> jdbc.update("""
                insert into cbom_components (id, tenant_id, asset_id, source_bom_id, bom_ref, component_fingerprint, name, asset_type,
                    primitive, key_size, active, created_at, updated_at)
                select gen_random_uuid(), tenant_id, asset_id, id, 'crypto/algorithm/rsa-2048', 'rsa-2048-' || id, 'RSA-2048', 'ALGORITHM',
                       'rsa', 2048, true, now(), now() from bom_ingestion_records where id = ?::uuid
                """, bomId));
        assertEquals(0L, (long) rsaFindings(bomId));

        JsonNode saved = json(mockMvc.perform(put("/api/bom/cbom/governance/rules").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content(draft)).andExpect(status().isOk()).andReturn());
        assertEquals(1L, (long) rsaFindings(bomId), "activating a 3072-bit minimum re-evaluates existing CBOMs");
        assertEquals("RSA keys of 2048 bits are below the minimum of 3072 bits.", inTenant(() -> jdbc.queryForObject("""
                select r.detail from cbom_risk_findings r join cbom_components c on c.id = r.cbom_component_id
                 where c.source_bom_id = ?::uuid and r.rule_id = 'CBOM-WEAK-KEY' and r.status = 'OPEN'
                """, String.class, bomId)));
        assertTrue(saved.path("history").get(0).path("impactJson").asText().contains("reevaluatedCboms"));
        assertEquals("PINNED", saved.path("versionPolicy").asText());
        assertEquals(3072, saved.path("parameters").path("minimumRsaBits").asInt());
        assertEquals("TENANT_UPDATE", saved.path("history").get(0).path("action").asText());
        assertEquals("raise baseline", saved.path("history").get(0).path("reason").asText());
    }

    @Test
    void policyProfileDefaultsToNistAndOnlyTighteningOverridesRestampExistingFindings() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        JsonNode initial = json(mockMvc.perform(get("/api/bom/cbom/policy-profile").header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk()).andReturn());
        assertEquals("NIST-IR-8547", initial.path("profileId").asText());
        assertTrue(initial.path("profiles").toString().contains("CNSA-2.0"));
        String nistKeyEstablishment = initial.path("effective").path("deadlines").path("KEY_ESTABLISHMENT").path("deprecateAfter").asText();

        String bomId = json(mockMvc.perform(push(admin, "?bomType=CBOM", "profile-" + UUID.randomUUID())).andExpect(status().is2xxSuccessful()).andReturn())
                .path("bomId").asText();
        inTenant(() -> jdbc.update("""
                insert into cbom_components (id, tenant_id, asset_id, source_bom_id, bom_ref, component_fingerprint, name, asset_type,
                    primitive, key_size, active, created_at, updated_at)
                select gen_random_uuid(), tenant_id, asset_id, id, 'crypto/algorithm/rsa-oaep', 'rsa-oaep-' || id, 'RSA-OAEP-3072', 'ALGORITHM',
                       'pke', 3072, true, now(), now() from bom_ingestion_records where id = ?::uuid
                """, bomId));

        String looser = "{\"profileId\":\"NIST-IR-8547\",\"overrides\":{\"deadlines\":{\"KEY_ESTABLISHMENT\":{\"deprecateAfter\":\"2040-01-01\"}},\"minimumClassicalBits\":1024}}";
        JsonNode rejected = json(mockMvc.perform(put("/api/bom/cbom/policy-profile").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content(looser)).andExpect(status().isBadRequest()).andReturn());
        assertEquals("PROFILE_OVERRIDE_REJECTED", rejected.path("code").asText());
        assertEquals(2, rejected.path("problems").size());

        String analyst = tokenFor("SECURITY_ANALYST");
        String stricter = "{\"profileId\":\"NIST-IR-8547\",\"overrides\":{\"deadlines\":{\"KEY_ESTABLISHMENT\":{\"deprecateAfter\":\"2029-06-30\"}}}}";
        mockMvc.perform(put("/api/bom/cbom/policy-profile").header("Authorization", "Bearer " + analyst)
                .contentType(MediaType.APPLICATION_JSON).content(stricter)).andExpect(status().isForbidden());
        JsonNode saved = json(mockMvc.perform(put("/api/bom/cbom/policy-profile").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content(stricter)).andExpect(status().isOk()).andReturn());
        assertTrue(saved.path("reevaluatedCboms").asInt() >= 1);
        assertEquals("2029-06-30", saved.path("effective").path("deadlines").path("KEY_ESTABLISHMENT").path("deprecateAfter").asText());
        assertTrue(!"2029-06-30".equals(nistKeyEstablishment), "the override is stricter than the published profile");

        Map<String, Object> stamped = inTenant(() -> jdbc.queryForMap("""
                select r.due_date::text as due, r.profile_id, r.recommended_replacement from cbom_risk_findings r
                  join cbom_components c on c.id = r.cbom_component_id
                 where c.source_bom_id = ?::uuid and c.bom_ref = 'crypto/algorithm/rsa-oaep' and r.rule_id = 'CBOM-QUANTUM-VULNERABLE'
                """, bomId));
        assertEquals("2029-06-30", stamped.get("due"));
        assertEquals("NIST-IR-8547", stamped.get("profile_id"));
        assertTrue(String.valueOf(stamped.get("recommended_replacement")).contains("ML-KEM-768"));
    }

    @Test
    void theLibraryCatalogIsPlatformReferenceDataAndOverridesBelongToTheTenant() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        JsonNode catalog = json(mockMvc.perform(get("/api/crypto-library-catalog").header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk()).andReturn());
        assertTrue(catalog.toString().contains("\"libraryKey\":\"openssl\""));
        assertEquals(0L, (long) jdbc.queryForObject("""
                select count(*) from information_schema.columns where table_schema = 'platform'
                   and table_name in ('crypto_library_catalog', 'pqc_policy_profiles') and column_name = 'tenant_id'
                """, Long.class), "platform reference tables hold no tenant data");
        mockMvc.perform(put("/api/platform/crypto-library-catalog").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("[]")).andExpect(status().isForbidden());

        JsonNode overrides = json(mockMvc.perform(put("/api/bom/cbom/library-overrides").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON)
                .content("[{\"purlName\":\"Org.Example/Crypto-Fork\",\"status\":\"PQC_READY\",\"note\":\"ML-KEM backport\",\"mlKemMinVersion\":\"2.1\",\"mlDsaMinVersion\":\" 2.3 \",\"evidence\":{"
                        + "\"sourceUrl\":\"https://example.test/fork\",\"scope\":\"ML-KEM-768 key exchange\",\"reviewedAt\":\"2026-12-20\","
                        + "\"condition\":null,\"conditionStatus\":\"NOT_APPLICABLE\"}}]"))
                .andExpect(status().isOk()).andReturn());
        assertEquals("org.example/crypto-fork", overrides.path("overrides").get(0).path("purlName").asText());
        assertEquals("2.1", overrides.path("overrides").get(0).path("mlKemMinVersion").asText());
        assertEquals("2.3", overrides.path("overrides").get(0).path("mlDsaMinVersion").asText());
        JsonNode evidence = overrides.path("overrides").get(0).path("evidence");
        assertEquals("https://example.test/fork", evidence.path("sourceUrl").asText());
        assertEquals("ML-KEM-768 key exchange", evidence.path("scope").asText());
        assertEquals("2026-12-20", evidence.path("reviewedAt").asText());
        assertEquals("NOT_APPLICABLE", evidence.path("conditionStatus").asText());
        for (String refused : new String[] {
                "{\"purlName\":\"x/y\",\"status\":\"PQC_READY\",\"evidence\":{\"sourceUrl\":\"http://example.test\"}}",
                "{\"purlName\":\"x/y\",\"status\":\"NOT_CRYPTO\",\"evidence\":{\"scope\":\"ML-KEM\"}}"}) {
            mockMvc.perform(put("/api/bom/cbom/library-overrides").header("Authorization", "Bearer " + admin)
                    .contentType(MediaType.APPLICATION_JSON).content("[" + refused + "]")).andExpect(status().isBadRequest());
        }
        mockMvc.perform(put("/api/bom/cbom/library-overrides").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON)
                .content("[{\"purlName\":\"x/y\",\"status\":\"NOT_CRYPTO\",\"mlKemMinVersion\":\"1.0\"}]"))
                .andExpect(status().isBadRequest());
        assertTrue(overrides.path("catalog").size() >= 10);
        mockMvc.perform(put("/api/bom/cbom/library-overrides").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON)
                .content("[{\"purlName\":\"a/b\",\"status\":\"PQC_READY\"},{\"purlName\":\"A/B\",\"status\":\"NOT_CRYPTO\"}]"))
                .andExpect(status().isBadRequest());
        assertEquals(1L, (long) inTenant(() -> jdbc.queryForObject("select count(*) from crypto_library_overrides", Long.class)));
    }

    @Test
    void pqcCampaignsTrackProgressAndPortfolioRollsUpByGroup() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String key = json(mockMvc.perform(post("/api/bom/ingest-keys").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"pqc\"}")).andExpect(status().isCreated()).andReturn()).path("token").asText();
        mockMvc.perform(push(key, "?bomType=CBOM", "pqc-" + UUID.randomUUID())).andExpect(status().is2xxSuccessful());
        for (int i = 0; i < 5; i++) deltaQueue.processPendingDeltas();
        int quantum = inTenant(() -> jdbc.update("""
                update findings set reason_code = 'QUANTUM_VULNERABLE'
                 where id in (select id from findings where finding_kind = 'CRYPTO' and status = 'OPEN' order by created_at limit 2)
                """));
        assertEquals(2, quantum);

        mockMvc.perform(post("/api/bom/cbom/pqc/campaigns").header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"PQC wave 1\"}")).andExpect(status().isBadRequest());
        JsonNode campaign = json(mockMvc.perform(post("/api/bom/cbom/pqc/campaigns").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"PQC wave 1\",\"dueAt\":\"2027-06-30T00:00:00Z\"}"))
                .andExpect(status().isCreated()).andReturn());
        String campaignId = campaign.path("summary").path("id").asText();

        JsonNode progress = json(mockMvc.perform(get("/api/bom/cbom/pqc/progress").header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk()).andReturn());
        assertEquals(2, progress.path("openQuantumVulnerable").asInt());
        assertEquals(2, progress.path("inCampaigns").asInt());
        assertEquals(0, progress.path("notInCampaign").asInt());
        JsonNode wave = progress.path("campaigns").get(0);
        assertEquals(campaignId, wave.path("campaignId").asText());
        assertEquals(2, wave.path("active").asInt());
        assertEquals(0, wave.path("remediated").asInt());
        // The findings have no owner subject, so owners are one Unowned bucket, never a free-text owner.
        assertEquals("UNOWNED", wave.path("owners").get(0).path("bucket").asText());
        assertEquals(0.0, wave.path("percentComplete").asDouble(), 0.0001);

        JsonNode portfolio = json(mockMvc.perform(get("/api/bom/cbom/portfolio?groupBy=environment").header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk()).andReturn());
        assertTrue(portfolio.path("groups").size() >= 1);
        int components = 0;
        for (JsonNode group : portfolio.path("groups")) components += group.path("components").asInt();
        assertTrue(components >= 9);
        mockMvc.perform(get("/api/bom/cbom/portfolio?groupBy=password").header("Authorization", "Bearer " + admin)).andExpect(status().isBadRequest());
    }

    // ---------------------------------------------------------------- helpers

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder push(String key, String query, String application) throws Exception {
        String body = Files.readString(Path.of("src/test/resources/fixtures/bom/cbom-9-assets.cdx.json"))
                .replace(SERIAL, "urn:uuid:" + UUID.randomUUID()).replace("scoutgrid-prototype-app", application);
        return post("/api/bom/ingest" + query).header("Authorization", "Bearer " + key)
                .contentType(MediaType.APPLICATION_JSON).content(body.getBytes(StandardCharsets.UTF_8));
    }

    private JsonNode pollStatus(String key, String bomId, String gateToken) throws Exception {
        var request = get("/api/bom/ingest/" + bomId + "/status").header("Authorization", "Bearer " + key);
        if (gateToken != null) request.header("X-Scout-Gate-Token", gateToken);
        return json(mockMvc.perform(request).andExpect(status().isOk()).andReturn());
    }

    private void awaitAssessment(String admin, String bomId) throws Exception {
        for (int attempt = 0; attempt < 60; attempt++) {
            worker.poll();
            JsonNode runs = json(mockMvc.perform(get("/api/bom/cbom/assessments?bomId=" + bomId).header("Authorization", "Bearer " + admin))
                    .andExpect(status().isOk()).andReturn());
            for (JsonNode run : runs) if ("SUCCEEDED".equals(run.path("status").asText())) return;
            Thread.sleep(250);
        }
        throw new AssertionError("assessment did not complete");
    }

    private String tokenFor(String role) throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        AppUser user = new AppUser();
        user.setExternalSubject(role.toLowerCase() + "-" + UUID.randomUUID() + "@example.test");
        user.setEmail(user.getExternalSubject());
        user.setDisplayName(role);
        user.setPasswordHash(PASSWORD_HASH);
        user.setPasswordSetAt(Instant.now());
        user.setStatus("ACTIVE");
        user = users.save(user);
        TenantMembership membership = new TenantMembership();
        membership.setUser(user);
        membership.setTenant(tenant);
        membership.setRole(role);
        membership.setStatus("ACTIVE");
        memberships.save(membership);
        MvcResult result = mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", user.getEmail(), "password", PASSWORD))))
                .andExpect(status().isOk()).andReturn();
        return com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$.token");
    }

    private long rsaFindings(String bomId) {
        return inTenant(() -> jdbc.queryForObject("""
                select count(*) from cbom_risk_findings r join cbom_components c on c.id = r.cbom_component_id
                 where c.source_bom_id = ?::uuid and r.rule_id = 'CBOM-WEAK-KEY' and r.status = 'OPEN'
                """, Long.class, bomId));
    }

    private <T> T inTenant(Supplier<T> work) {
        Tenant tenant = tenantService.getDefaultTenant();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            return work.get();
        } finally {
            TenantContext.clear();
        }
    }

    private JsonNode json(MvcResult result) throws Exception {
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }
}
