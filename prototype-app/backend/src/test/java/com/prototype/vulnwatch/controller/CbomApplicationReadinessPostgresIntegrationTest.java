package com.prototype.vulnwatch.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.cbom.CbomReadinessReconcileJob;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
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

/** Application PQC readiness (plan B4): computed on ingest and delete, listed worst first, and reconciled nightly. */
@PostgresControllerIntegrationTest
class CbomApplicationReadinessPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("cbom_readiness");
    private static final String JWT_SECRET = "cbom-readiness-regression-secret-32-bytes";
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));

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
    @Autowired private CbomReadinessReconcileJob reconcile;

    @Test
    void readinessFollowsTheCbomFromIngestToDeletionAndIsListedWorstFirst() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String analyst = tokenFor("SECURITY_ANALYST");
        String suffix = UUID.randomUUID().toString().substring(0, 8);

        String readyBom = pushed(admin, cbom("ready-" + suffix,
                alg("ML-KEM-768", "kem"), alg("ML-DSA-65", "signature"), alg("AES-256-GCM", "ae")));
        String vulnerableBom = pushed(admin, cbom("vulnerable-" + suffix,
                alg("RSA-OAEP-3072", "pke"), alg("ECDSA-P256", "signature")));
        UUID readyAsset = assetOf(readyBom);
        UUID vulnerableAsset = assetOf(vulnerableBom);

        JsonNode vulnerable = json(mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset)
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals("QUANTUM_VULNERABLE", vulnerable.path("application").path("state").asText(), vulnerable.toString());
        assertEquals(1, vulnerable.path("application").path("vulnerableKeyEstablishment").asInt());
        assertEquals(1, vulnerable.path("application").path("vulnerableSignature").asInt());
        assertFalse(vulnerable.path("application").path("hndlExposed").asBoolean());
        assertEquals(1, vulnerable.path("sourceBomIds").size());
        assertEquals("NIST-IR-8547", vulnerable.path("profileId").asText());

        JsonNode ready = json(mockMvc.perform(get("/api/bom/cbom/applications/" + readyAsset)
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals("PQC_READY", ready.path("application").path("state").asText(), ready.toString());
        assertEquals(0, ready.path("application").path("blockerCount").asInt());

        // Worst first, one per page.
        JsonNode first = json(mockMvc.perform(get("/api/bom/cbom/applications?limit=1&q=" + suffix)
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals(vulnerableAsset.toString(), first.path("items").get(0).path("assetId").asText());
        String cursor = first.path("nextCursor").asText();
        JsonNode second = json(mockMvc.perform(get("/api/bom/cbom/applications?limit=1&q=" + suffix + "&cursor=" + cursor)
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals(readyAsset.toString(), second.path("items").get(0).path("assetId").asText());
        assertTrue(second.path("nextCursor").isMissingNode(), "the last page carries no cursor (nulls are omitted)");
        JsonNode filtered = json(mockMvc.perform(get("/api/bom/cbom/applications?state=pqc_ready&q=" + suffix)
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals(1, filtered.path("items").size());
        mockMvc.perform(get("/api/bom/cbom/applications?state=SAFE").header("Authorization", "Bearer " + analyst))
                .andExpect(status().isBadRequest());

        JsonNode summary = json(mockMvc.perform(get("/api/bom/cbom/applications/summary?q=" + suffix)
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals(2, summary.path("applications").asInt());
        assertEquals(1, summary.path("states").path("QUANTUM_VULNERABLE").asInt());
        assertEquals(1, summary.path("states").path("PQC_READY").asInt());

        // Long-lived data behind quantum-vulnerable key establishment is harvest-now-decrypt-later exposed.
        mockMvc.perform(put("/api/bom/cbom/applications/" + vulnerableAsset + "/data-secrecy").header("Authorization", "Bearer " + analyst)
                .contentType(MediaType.APPLICATION_JSON).content("{\"dataSecrecyYears\":15}")).andExpect(status().isForbidden());
        mockMvc.perform(put("/api/bom/cbom/applications/" + vulnerableAsset + "/data-secrecy").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"dataSecrecyYears\":101}")).andExpect(status().isBadRequest());
        JsonNode exposed = json(mockMvc.perform(put("/api/bom/cbom/applications/" + vulnerableAsset + "/data-secrecy")
                .header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON).content("{\"dataSecrecyYears\":15}"))
                .andExpect(status().isOk()).andReturn());
        assertTrue(exposed.path("application").path("hndlExposed").asBoolean());
        assertEquals(15, exposed.path("dataSecrecyYears").asInt());
        mockMvc.perform(put("/api/bom/cbom/applications/" + UUID.randomUUID() + "/data-secrecy").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"dataSecrecyYears\":5}")).andExpect(status().isNotFound());

        JsonNode risk = json(mockMvc.perform(get("/api/bom/application-risk").header("Authorization", "Bearer " + analyst))
                .andExpect(status().isOk()).andReturn());
        JsonNode riskRow = null;
        for (JsonNode row : risk) if (vulnerableAsset.toString().equals(row.path("assetId").asText())) riskRow = row;
        assertNotNull(riskRow, risk.toString());
        assertEquals("QUANTUM_VULNERABLE", riskRow.path("pqcState").asText());
        assertTrue(riskRow.path("hndlExposed").asBoolean());

        // The nightly run snapshots the day; a second run the same day replaces it.
        Tenant tenant = tenantService.getDefaultTenant();
        reconcile.run(tenant);
        reconcile.run(tenant);
        assertEquals(1L, (long) inTenant(() -> jdbc.queryForObject("""
                select count(*) from cbom_readiness_snapshots
                 where snapshot_date = current_date and state = 'QUANTUM_VULNERABLE' and hndl_exposed >= 1
                """, Long.class)));

        JsonNode trend = json(mockMvc.perform(get("/api/bom/cbom/portfolio/readiness/trend?days=30")
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals(1, trend.size());
        assertTrue(trend.get(0).path("states").path("QUANTUM_VULNERABLE").asInt() >= 1);
        JsonNode portfolio = json(mockMvc.perform(get("/api/bom/cbom/portfolio/readiness?groupBy=businessCriticality")
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals("businessCriticality", portfolio.path("groupBy").asText());
        int grouped = 0;
        for (JsonNode group : portfolio.path("groups")) grouped += group.path("applications").asInt();
        assertTrue(grouped >= 2, portfolio.toString());
        mockMvc.perform(get("/api/bom/cbom/portfolio/readiness?groupBy=color").header("Authorization", "Bearer " + analyst))
                .andExpect(status().isBadRequest());

        // A second CBOM repeating one algorithm: the merged export carries it once, with both source documents.
        String secondBom = pushed(admin, "&correlator=tls-" + suffix,
                cbom("vulnerable-" + suffix, alg("RSA-OAEP-3072", "pke"), alg("SHA-256", "hash")));
        assertEquals(vulnerableAsset, assetOf(secondBom));
        for (String spec : new String[] {"1.6", "1.7"}) {
            MvcResult exported = mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset + "/cbom?specVersion=" + spec)
                    .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn();
            JsonNode merged = json(exported);
            assertEquals(spec, merged.path("specVersion").asText());
            assertTrue(com.prototype.vulnwatch.service.cbom.CbomSchemaValidator.validate(merged).valid(), merged.toString());
            int rsa = 0;
            for (JsonNode component : merged.path("components")) {
                if (!"RSA-OAEP-3072".equals(component.path("name").asText())) continue;
                rsa++;
                assertEquals(2, component.path("properties").size(), component.toString());
                assertEquals("scoutgrid:source-bom", component.path("properties").get(0).path("name").asText());
            }
            assertEquals(1, rsa, merged.toString());
        }
        mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset + "/cbom?specVersion=1.4")
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isBadRequest());

        MvcResult report = mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset + "/report?format=json")
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn();
        JsonNode reportBody = json(report);
        assertEquals("scoutgrid.cbom.application-readiness/2.0", reportBody.path("schema").asText());
        assertEquals(reportBody.path("checksum").asText(), report.getResponse().getHeader("X-Report-Checksum"));
        assertTrue(reportBody.path("rulePackage").path("digest").asText().startsWith("sha256:"));
        String csv = mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset + "/report?format=csv")
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertTrue(csv.startsWith("section,item,value\n") && csv.contains("application,state,QUANTUM_VULNERABLE"), csv);
        String html = mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset + "/report?format=html")
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertTrue(html.startsWith("<!DOCTYPE html>") && html.contains("PQC readiness: vulnerable-" + suffix), html);
        byte[] pdf = mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset + "/report?format=pdf")
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk())
                .andExpect(header().string("Content-Type", org.hamcrest.Matchers.startsWith("application/pdf")))
                .andReturn().getResponse().getContentAsByteArray();
        assertTrue(pdf.length > 500 && new String(pdf, 0, 5, java.nio.charset.StandardCharsets.US_ASCII).equals("%PDF-"), "PDF report");
        mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset + "/report?format=docx")
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isBadRequest());
        assertTrue(inTenant(() -> jdbc.queryForObject(
                "select count(*) from audit_events where action in ('cbom.application.exported', 'cbom.application.report_generated')",
                Long.class)) >= 5);
        // The migration block of a quantum-vulnerable key-establishment finding.
        UUID keFinding = inTenant(() -> jdbc.queryForObject("""
                select r.id from cbom_risk_findings r join cbom_components c on c.id = r.cbom_component_id
                 where c.source_bom_id = ?::uuid and c.name = 'RSA-OAEP-3072' and r.due_date is not null limit 1
                """, UUID.class, vulnerableBom));
        JsonNode migration = json(mockMvc.perform(get("/api/bom/cbom/findings/" + keFinding + "/migration?findingId=" + UUID.randomUUID())
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals("NIST-IR-8547", migration.path("profileId").asText());
        assertEquals("2030-12-31", migration.path("deprecateAfter").asText());
        assertEquals("2035-12-31", migration.path("disallowAfter").asText());
        assertTrue(migration.path("recommendedReplacement").asText().contains("ML-KEM"), migration.toString());
        assertTrue(migration.path("hndlExposed").asBoolean());
        assertEquals(0, migration.path("campaigns").size());
        mockMvc.perform(get("/api/bom/cbom/findings/" + UUID.randomUUID() + "/migration").header("Authorization", "Bearer " + analyst))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/bom/inventory/" + secondBom).header("Authorization", "Bearer " + admin))
                .andExpect(status().is2xxSuccessful());

        // Deleting the only CBOM leaves the application without crypto evidence.
        mockMvc.perform(delete("/api/bom/inventory/" + vulnerableBom).header("Authorization", "Bearer " + admin))
                .andExpect(status().is2xxSuccessful());
        JsonNode gone = json(mockMvc.perform(get("/api/bom/cbom/applications/" + vulnerableAsset)
                .header("Authorization", "Bearer " + analyst)).andExpect(status().isOk()).andReturn());
        assertEquals("NO_CRYPTO_EVIDENCE", gone.path("application").path("state").asText());
        assertEquals("NO_CBOM", gone.path("application").path("noEvidenceReason").asText());
        mockMvc.perform(get("/api/bom/cbom/applications/" + UUID.randomUUID()).header("Authorization", "Bearer " + analyst))
                .andExpect(status().isNotFound());
    }

    @Test
    void readinessTablesAreTenantIsolated() {
        for (String table : new String[] {"cbom_application_readiness", "cbom_readiness_snapshots"}) {
            Map<String, Object> flags = inTenant(() -> jdbc.queryForMap("""
                    select c.relrowsecurity, c.relforcerowsecurity,
                           (select count(*) from pg_policy p where p.polrelid = c.oid and p.polname = 'tenant_isolation') policies
                      from pg_class c where c.oid = to_regclass(?)
                    """, table));
            assertEquals(Boolean.TRUE, flags.get("relrowsecurity"), table);
            assertEquals(Boolean.TRUE, flags.get("relforcerowsecurity"), table);
            assertEquals(1L, ((Number) flags.get("policies")).longValue(), table);
        }
    }

    private static String alg(String name, String primitive) {
        return "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"" + name + "\",\"name\":\"" + name
                + "\",\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{\"primitive\":\"" + primitive + "\"}}}";
    }

    private static String cbom(String app, String... components) {
        return "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"" + app
                + "\",\"bom-ref\":\"app\"}},\"components\":[" + String.join(",", components) + "]}";
    }

    private String pushed(String token, String body) throws Exception {
        return pushed(token, "", body);
    }

    private String pushed(String token, String query, String body) throws Exception {
        return json(mockMvc.perform(post("/api/bom/ingest?bomType=CBOM" + query).header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON).content(body.getBytes(StandardCharsets.UTF_8)))
                .andExpect(status().is2xxSuccessful()).andReturn()).path("bomId").asText();
    }

    private UUID assetOf(String bomId) {
        return inTenant(() -> jdbc.queryForObject("select asset_id from bom_ingestion_records where id = ?::uuid", UUID.class, bomId));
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
