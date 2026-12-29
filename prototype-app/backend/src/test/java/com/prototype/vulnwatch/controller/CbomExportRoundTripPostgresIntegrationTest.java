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
        registry.add("app.ingestion.admission.max-accepted-jobs-per-window", () -> "1000");
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private TenantService tenantService;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private com.prototype.vulnwatch.service.cbom.CbomAssessmentService assessments;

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

    private static String protocols(String spec, String application) {
        String suite = "1.7".equals(spec) ? ",\"tlsGroups\":[\"X25519MLKEM768\"],\"tlsSignatureSchemes\":[\"rsa_pss_rsae_sha256\"]" : "";
        String transforms = "1.7".equals(spec)
                ? "{\"encr\":[{\"name\":\"ENCR_AES_GCM_16\",\"keyLength\":256,\"algorithm\":\"AES-256-GCM\"}],\"ke\":[{\"group\":36}],\"esn\":true}"
                : "{\"encr\":[\"AES-256-GCM\"],\"esn\":true}";
        return "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"" + spec + "\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"" + application
                + "\",\"bom-ref\":\"app\"}},\"components\":[" + alg("AES-256-GCM", "ae") + ",{\"type\":\"cryptographic-asset\",\"bom-ref\":\"tls\""
                + ",\"name\":\"TLS\",\"cryptoProperties\":{\"assetType\":\"protocol\",\"protocolProperties\":{\"type\":\"tls\",\"version\":\"1.3\","
                + "\"cipherSuites\":[{\"name\":\"TLS_AES_256_GCM_SHA384\",\"algorithms\":[\"AES-256-GCM\"]" + suite + "}]}}}"
                + ",{\"type\":\"cryptographic-asset\",\"bom-ref\":\"ike\",\"name\":\"IKEv2\",\"cryptoProperties\":{\"assetType\":\"protocol\","
                + "\"protocolProperties\":{\"type\":\"ike\",\"version\":\"2\",\"ikev2TransformTypes\":" + transforms + "}}}],"
                + "\"dependencies\":[{\"ref\":\"app\",\"dependsOn\":[\"tls\",\"ike\"]}]}";
    }

    /** What the protocols of a document declare, without the references, whose names each export chooses. */
    private List<Map<String, Object>> details(String bomId) {
        return inTenant(() -> jdbc.queryForList("select name, (cipher_suites -> 0) - 'algorithms' as suite, ikev2_transform_types -> 'ke' as ke,"
                + " ikev2_transform_types -> 'esn' as esn, ikev2_transform_types #>> '{encr,0,name}' as encr, ikev2_transform_types #>> '{encr,0,keyLength}' as bits"
                + " from cbom_components where source_bom_id = ?::uuid and asset_type = 'PROTOCOL' order by name", bomId));
    }

    @Test
    void protocolDetailsSurviveAnExportAndAnImportAndTheOlderSpecSaysWhatItLeavesOut() throws Exception {
        String original = ingest(protocols("1.7", "protocols-" + UUID.randomUUID()));
        Map<String, Object> judged = readiness(original);
        assertEquals("QUANTUM_VULNERABLE", judged.get("state"), "RSA signatures stay vulnerable behind a hybrid key exchange");
        assertEquals(0, judged.get("vulnerable_key_establishment"));
        assertTrue(edges(original).contains("IKEv2|USES_ALGORITHM|AES-256-GCM"), edges(original).toString());
        JsonNode current = export(original, "1.7");
        rename(current);
        String again = ingest(current.toString());
        assertEquals(details(original), details(again));
        assertEquals(edges(original), edges(again));
        assertEquals(judged, readiness(again));

        JsonNode older = export(original, "1.6");
        assertTrue(older.findValues("tlsGroups").isEmpty(), older.toString());
        String omitted = older.toString();
        assertTrue(omitted.contains("cipherSuites.tlsGroups, cipherSuites.tlsSignatureSchemes"), omitted);
        assertTrue(omitted.contains("ikev2TransformTypes.encr.keyLength, ikev2TransformTypes.encr.name, ikev2TransformTypes.ke.group"), omitted);
        assertTrue(!current.toString().contains("scoutgrid:omitted-fields"), current.toString());

        String references = ingest(protocols("1.6", "protocols-" + UUID.randomUUID()));
        JsonNode kept = export(references, "1.6");
        assertEquals(1, kept.findValue("ikev2TransformTypes").path("encr").size(), kept.toString());
        assertTrue(!kept.toString().contains("scoutgrid:omitted-fields"), kept.toString());
        export(references, "1.7");
    }

    @Test
    void anAlgorithmALibraryProvidesIsUsedWhereTheApplicationCallsThatLibrary() throws Exception {
        String at = ",\"evidence\":{\"occurrences\":[{\"location\":\"lib/insecurity.ts\",\"line\":54}]}}";
        String rsa = alg("RSA-2048", "signature");
        String document = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"located-" + UUID.randomUUID()
                + "\",\"bom-ref\":\"app\"}},\"components\":[{\"type\":\"library\",\"bom-ref\":\"jws\",\"name\":\"jws\",\"version\":\"0.2.6\""
                + ",\"purl\":\"pkg:npm/jws@0.2.6\"" + at + "," + rsa.substring(0, rsa.length() - 1) + at + "," + alg("SHA-512", "hash")
                + "],\"dependencies\":[{\"ref\":\"jws\",\"provides\":[\"RSA-2048\",\"SHA-512\"]}]}";
        String bom = ingest(document);
        assertTrue(edges(bom).contains("ASSET|APPLICATION_USES|RSA-2048"), edges(bom).toString());
        assertTrue(edges(bom).contains("ASSET|LIBRARY_CAPABILITY|SHA-512"), edges(bom).toString());
        assertEquals("QUANTUM_VULNERABLE", readiness(bom).get("state"));
        JsonNode export = export(bom, "1.6");
        rename(export);
        assertEquals(edges(bom), edges(ingest(export.toString())));
    }

    @Test
    void rereadingTheOriginalFileFillsDetailsAnOlderReaderDiscardedAndChangesNothingElse() throws Exception {
        String document = protocols("1.7", "reread-" + UUID.randomUUID());
        String bom = ingest(document);
        String asset = inTenant(() -> jdbc.queryForObject("select asset_id::text from bom_ingestion_records where id = ?::uuid", String.class, bom));
        List<Map<String, Object>> details = details(bom);
        List<String> ids = ids(bom);
        assertEquals("ALREADY_CURRENT", reread(asset, document, 200).path("outcome").asText());
        // The rows an older reader version left behind.
        inTenant(() -> jdbc.update("update cbom_components set ikev2_transform_types = null, cipher_suites = cipher_suites #- '{0,tlsGroups}' #- '{0,tlsSignatureSchemes}'"
                + " where source_bom_id = ?::uuid and asset_type = 'PROTOCOL'", bom));
        inTenant(() -> jdbc.update("update bom_ingestion_records set cbom_extractor_version = null, cbom_extracted_at = null where id = ?::uuid", bom));
        UUID before = assess(bom);
        assertEquals(before, assess(bom), "an unchanged document keeps its run");
        Object ingestedAt = inTenant(() -> jdbc.queryForObject("select ingested_at from bom_ingestion_records where id = ?::uuid", Object.class, bom));

        reread(asset, document + " ", 409);
        assertTrue(!details.equals(details(bom)));
        assertEquals("REREAD", reread(asset, document, 200).path("outcome").asText());
        assertEquals(details, details(bom));
        assertEquals(ids, ids(bom), "assets keep their ids");
        assertEquals(ingestedAt, inTenant(() -> jdbc.queryForObject("select ingested_at from bom_ingestion_records where id = ?::uuid", Object.class, bom)));
        assertEquals("ALREADY_CURRENT", reread(asset, document, 200).path("outcome").asText());
        assertEquals(ids, ids(bom));
        UUID after = assess(bom);
        assertTrue(!before.equals(after), "the run from before the re-read is not reused");
        assertEquals(after, assess(bom));
    }

    @Test
    void aProtocolReadByAnOlderVersionSaysItsDetailsAreMissing() throws Exception {
        String document = protocols("1.7", "older-" + UUID.randomUUID());
        String bom = ingest(document);
        inTenant(() -> jdbc.update("update bom_ingestion_records set cbom_extractor_version = null where id = ?::uuid", bom));
        String asset = inTenant(() -> jdbc.queryForObject("select asset_id::text from bom_ingestion_records where id = ?::uuid", String.class, bom));
        mockMvc.perform(asPlatformOwner(com.prototype.vulnwatch.support.AuthRequest.authedPut("/api/bom/cbom/applications/" + asset + "/data-secrecy"))
                .contentType("application/json").content("{\"dataSecrecyYears\":5}")).andExpect(status().isOk());
        assertTrue(blockers(bom).contains("PROTOCOL_DETAILS_NOT_CAPTURED"), blockers(bom));
        reread(asset, document, 200);
        assertTrue(!blockers(bom).contains("PROTOCOL_DETAILS_NOT_CAPTURED"), blockers(bom));
    }

    private UUID assess(String bomId) {
        return inTenant(() -> assessments.assess(tenantService.getDefaultTenant(), UUID.fromString(bomId)).id());
    }

    private String blockers(String bomId) {
        return inTenant(() -> jdbc.queryForObject("select r.blockers::text from cbom_application_readiness r"
                + " join bom_ingestion_records b on b.asset_id = r.asset_id where b.id = ?::uuid", String.class, bomId));
    }

    private List<String> ids(String bomId) {
        return inTenant(() -> jdbc.queryForList("select id::text from cbom_components where source_bom_id = ?::uuid order by 1", String.class, bomId));
    }

    private JsonNode reread(String asset, String document, int expected) throws Exception {
        return json(mockMvc.perform(asPlatformOwner(authedPost("/api/bom/cbom/applications/" + asset + "/cbom/reread")).contentType("application/octet-stream")
                .content(document.getBytes(StandardCharsets.UTF_8))).andExpect(status().is(expected)).andReturn());
    }

    private JsonNode export(String bomId, String spec) throws Exception {
        String asset = inTenant(() -> jdbc.queryForObject("select asset_id::text from bom_ingestion_records where id = ?::uuid", String.class, bomId));
        return get("/api/bom/cbom/applications/" + asset + "/cbom?specVersion=" + spec);
    }

    private static void rename(JsonNode export) {
        var application = (ObjectNode) export.path("metadata").path("component");
        application.put("name", "again-" + UUID.randomUUID()).remove("properties");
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
