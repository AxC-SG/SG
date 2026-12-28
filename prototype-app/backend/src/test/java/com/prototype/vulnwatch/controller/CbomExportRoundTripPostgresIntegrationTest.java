package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.asPlatformOwner;
import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** The merged CBOM export carries its documents' relationships, against real PostgreSQL. */
@PostgresControllerIntegrationTest
class CbomExportRoundTripPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("cbom_export_round_trip");
    private static final String SERIAL = "urn:uuid:5c1b7a52-3f0e-4d7b-9a1e-0b6c2d4e8f11";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private TenantService tenantService;
    @Autowired private JdbcTemplate jdbc;

    @Test
    void anExportKeepsTheRelationshipsWhenItIsImportedAgain() throws Exception {
        String offered = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"offered-" + UUID.randomUUID()
                + "\",\"bom-ref\":\"app\"}},\"components\":[{\"type\":\"library\",\"bom-ref\":\"lib\",\"name\":\"openssl\",\"version\":\"3.5.0\""
                + ",\"purl\":\"pkg:generic/openssl@3.5.0\"}," + alg("X25519MLKEM768", "kem") + "," + alg("X25519", "key-agree") + ","
                + alg("ML-KEM-768", "kem") + "," + alg("RSA-2048", "pke") + "],\"dependencies\":[{\"ref\":\"app\",\"dependsOn\":[\"lib\",\"X25519MLKEM768\"]}"
                + ",{\"ref\":\"X25519MLKEM768\",\"dependsOn\":[\"X25519\",\"ML-KEM-768\"]}"
                + ",{\"ref\":\"lib\",\"provides\":[\"X25519MLKEM768\",\"X25519\",\"ML-KEM-768\",\"RSA-2048\"]}]}";
        List<String> originals = List.of(ingest(offered), push("typed-" + UUID.randomUUID()));
        assertTrue(edges(originals.get(0)).contains("ASSET|LIBRARY_CAPABILITY|RSA-2048"), edges(originals.get(0)).toString());
        assertTrue(edges(originals.get(0)).contains("X25519MLKEM768|HYBRID_PART|X25519"), edges(originals.get(0)).toString());
        for (String original : originals) for (String spec : new String[] {"1.6", "1.7"}) {
            String asset = inTenant(() -> jdbc.queryForObject("select asset_id::text from bom_ingestion_records where id = ?::uuid", String.class, original));
            JsonNode export = get("/api/bom/cbom/applications/" + asset + "/cbom?specVersion=" + spec);
            Set<String> refs = new HashSet<>(List.of("application"));
            export.path("components").forEach(component -> refs.add(component.path("bom-ref").asText()));
            export.findValues("algorithms").forEach(list -> list.forEach(ref -> assertTrue(refs.contains(ref.asText()), ref.asText())));
            for (JsonNode dependency : export.path("dependencies")) {
                assertTrue(refs.contains(dependency.path("ref").asText()), dependency.toString());
                for (String kind : new String[] {"dependsOn", "provides"}) {
                    dependency.path(kind).forEach(ref -> assertTrue(refs.contains(ref.asText()), ref.asText()));
                }
            }
            var application = (ObjectNode) export.path("metadata").path("component");
            application.put("name", "again-" + UUID.randomUUID()).remove("properties");
            String again = ingest(export.toString());
            assertEquals(edges(original), edges(again), spec);
            assertEquals(readiness(original), readiness(again), spec);
        }
    }

    private String ingest(String document) throws Exception {
        return json(mockMvc.perform(asPlatformOwner(authedPost("/api/bom/ingest?bomType=CBOM")).contentType("application/json")
                .content(document.getBytes(StandardCharsets.UTF_8))).andExpect(status().is2xxSuccessful()).andReturn()).path("bomId").asText();
    }

    private List<String> edges(String bomId) {
        return inTenant(() -> jdbc.queryForList("select coalesce(s.name, r.source_type) || '|' || r.relationship_type || '|' || t.name"
                + " from cbom_relationships r left join cbom_components s on s.id = r.source_id join cbom_components t on t.id = r.target_id"
                + " where r.source_bom_id = ?::uuid order by 1", String.class, bomId));
    }

    private Map<String, Object> readiness(String bomId) {
        return inTenant(() -> jdbc.queryForMap("select r.state, r.confidence, r.vulnerable_key_establishment, jsonb_array_length(r.blockers) blockers"
                + " from cbom_application_readiness r join bom_ingestion_records b on b.asset_id = r.asset_id where b.id = ?::uuid", bomId));
    }

    private static String alg(String name, String primitive) {
        return "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"" + name + "\",\"name\":\"" + name
                + "\",\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{\"primitive\":\"" + primitive + "\"}}}";
    }

    private String push(String application) throws Exception {
        return ingest(Files.readString(Path.of("src/test/resources/fixtures/bom/cbom-9-assets.cdx.json"))
                .replace(SERIAL, "urn:uuid:" + UUID.randomUUID()).replace("scoutgrid-prototype-app", application));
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

    private JsonNode get(String path) throws Exception {
        return json(mockMvc.perform(asPlatformOwner(authedGet(path))).andExpect(status().isOk()).andReturn());
    }
}
