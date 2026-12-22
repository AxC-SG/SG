package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.asPlatformOwner;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * CBOM ingestion scale benchmark (plan B3). With {@code -Dcbom.perf=true} it pushes a CBOM of
 * {@code cbom.perf.components} assets (default 10,000) and checks the targets: the first ingest in
 * under 60 s and an unchanged re-push in under 5 s. Without it, a 500-asset document checks the same
 * batched write path for correctness. Timings are printed for the record.
 *
 * <pre>mvn -Ppostgres-it verify -Dtest=NoSuchTest -Dsurefire.failIfNoSpecifiedTests=false \
 *   -Dit.test=CbomIngestionScaleBenchmarkPostgresIntegrationTest -Dcbom.perf=true -Dcbom.perf.components=100000</pre>
 */
@PostgresControllerIntegrationTest
class CbomIngestionScaleBenchmarkPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("cbom_ingest_scale");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private TenantService tenantService;

    @Test
    void aLargeCbomIngestsInBatchesAndAnUnchangedRepushIsFree() throws Exception {
        boolean perf = Boolean.getBoolean("cbom.perf");
        int size = Integer.getInteger("cbom.perf.components", perf ? 10_000 : 500);
        String app = "scale-" + UUID.randomUUID();
        byte[] body = document(app, size);

        long started = System.nanoTime();
        JsonNode created = objectMapper.readTree(mockMvc.perform(push(body)).andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString());
        long firstMillis = (System.nanoTime() - started) / 1_000_000;
        String bomId = created.path("bomId").asText();
        assertEquals(size, created.path("componentCount").asInt());

        started = System.nanoTime();
        JsonNode again = objectMapper.readTree(mockMvc.perform(push(body)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        long repushMillis = (System.nanoTime() - started) / 1_000_000;
        assertEquals("UNCHANGED", again.path("action").asText());

        long stored = inTenant(() -> jdbc.queryForObject(
                "select count(*) from cbom_components where source_bom_id = ?::uuid and active", Long.class, bomId));
        assertEquals(size, stored, "every asset is stored once");
        // One in three assets is weak (MD5), and every RSA one is quantum-vulnerable.
        long weak = inTenant(() -> jdbc.queryForObject("""
                select count(*) from cbom_risk_findings r join cbom_components c on c.id = r.cbom_component_id
                 where c.source_bom_id = ?::uuid and r.rule_id = 'CBOM-WEAK-ALGORITHM' and r.status = 'OPEN'
                """, Long.class, bomId));
        assertEquals((size + 2) / 3, weak);
        long classified = inTenant(() -> jdbc.queryForObject(
                "select count(*) from cbom_components where source_bom_id = ?::uuid and quantum_class is not null", Long.class, bomId));
        assertEquals(size, classified);

        System.out.printf("cbom_ingest_benchmark components=%d first_ms=%d repush_ms=%d%n", size, firstMillis, repushMillis);
        if (perf && size <= 10_000) {
            assertTrue(firstMillis < 60_000, "10k components ingest in under 60 s (took " + firstMillis + " ms)");
        }
        if (perf) {
            assertTrue(repushMillis < 5_000, "an unchanged re-push takes under 5 s (took " + repushMillis + " ms)");
        }
    }

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder push(byte[] body) {
        return asPlatformOwner(authedPost("/api/bom/ingest?bomType=CBOM")).contentType("application/json").content(body);
    }

    /** Distinct algorithms cycling through RSA (vulnerable), MD5 (weak) and AES-256 (safe). */
    private static byte[] document(String app, int size) {
        StringBuilder components = new StringBuilder(size * 180);
        for (int index = 0; index < size; index++) {
            if (index > 0) components.append(',');
            String properties = switch (index % 3) {
                case 0 -> "\"primitive\":\"hash\",\"algorithmFamily\":\"MD5\"";
                case 1 -> "\"primitive\":\"signature\",\"algorithmFamily\":\"RSASSA-PSS\",\"parameterSetIdentifier\":\"3072\"";
                default -> "\"primitive\":\"ae\",\"algorithmFamily\":\"AES\",\"parameterSetIdentifier\":\"256\",\"mode\":\"gcm\"";
            };
            components.append("{\"type\":\"cryptographic-asset\",\"bom-ref\":\"alg-").append(index)
                    .append("\",\"name\":\"algorithm-").append(index)
                    .append("\",\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{")
                    .append(properties).append("}}}");
        }
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"" + app
                + "\",\"bom-ref\":\"app\"}},\"components\":[" + components + "]}").getBytes(StandardCharsets.UTF_8);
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
}
