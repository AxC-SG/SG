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
        registry.add("app.ingestion.admission.max-accepted-jobs-per-window", () -> "1000");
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
    @Autowired private com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService libraryCatalog;
    @Autowired private com.prototype.vulnwatch.service.cbom.CbomAssessmentService assessments;
    @Autowired private com.prototype.vulnwatch.service.cbom.CbomLibraryUsageReviewService usageReviews;
    @Autowired private com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService readiness;
    @Autowired private com.prototype.vulnwatch.service.cbom.CbomIngestionService ingestion;
    @Autowired private com.prototype.vulnwatch.repo.BomIngestionRecordRepository boms;
    @Autowired private org.springframework.transaction.support.TransactionTemplate transactions;

    @Test
    void seededSbomLibraryAssessmentsSeparateLegacyProvidersFromContextRequiredUtilities() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String name = "seeded-sbom-catalog-" + UUID.randomUUID().toString().substring(0, 8);
        String body = cbom(name,
                "{\"type\":\"library\",\"bom-ref\":\"crypto-js\",\"name\":\"crypto-js\",\"version\":\"3.3.0\",\"purl\":\"pkg:npm/crypto-js@3.3.0\"}",
                "{\"type\":\"library\",\"bom-ref\":\"bcprov\",\"name\":\"bcprov-jdk15on\",\"version\":\"1.62\",\"purl\":\"pkg:maven/org.bouncycastle/bcprov-jdk15on@1.62?type=jar\"}");
        String bom = json(mockMvc.perform(post("/api/bom/ingest?bomType=SBOM").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().is2xxSuccessful()).andReturn()).path("bomId").asText();
        JsonNode detail = json(mockMvc.perform(get("/api/bom/cbom/applications/" + assetOf(bom))
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals("NO_CRYPTO_EVIDENCE", detail.path("application").path("state").asText());
        assertEquals(2, detail.path("libraries").size());
        java.util.Map<String,JsonNode> libraries = new java.util.HashMap<>();
        detail.path("libraries").forEach(l -> libraries.put(l.path("libraryKey").asText(), l));
        assertEquals("UNKNOWN", libraries.get("npm-crypto-js").path("status").asText());
        assertTrue(libraries.get("npm-crypto-js").path("reason").asText().contains("usage evidence"));
        assertEquals("UPGRADE_NEEDED", libraries.get("bouncy-castle-bcprov-jdk15on").path("status").asText());
        assertTrue(libraries.get("bouncy-castle-bcprov-jdk15on").path("reason").asText().contains("jdk18on"));
        assertEquals(0, detail.path("application").path("confidence").asInt());
    }

    @Test
    void sbomReassessmentRefreshesLibraryCatalogEvenWhenAnEvaluationIsAlreadyQueued() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String name = "sbom-catalog-" + UUID.randomUUID().toString().substring(0, 8);
        String library = "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70";
        String body = cbom(name, "{\"type\":\"library\",\"bom-ref\":\"" + library + "\",\"name\":\"bcprov-jdk18on\",\"version\":\"1.70\",\"purl\":\"" + library + "\"}");
        String bom = json(mockMvc.perform(post("/api/bom/ingest?bomType=SBOM").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().is2xxSuccessful()).andReturn()).path("bomId").asText();
        UUID asset = assetOf(bom);
        // As if the library had not been in the catalog when the application was last computed.
        inTenant(() -> jdbc.update("update cbom_application_readiness set library_status = 'NONE', libraries = '[]' where asset_id = ?", asset));
        JsonNode first = json(mockMvc.perform(post("/api/bom/evaluations/bom/" + bom).header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"mode\":\"ALL\"}")).andExpect(status().is2xxSuccessful()).andReturn());
        JsonNode second = json(mockMvc.perform(post("/api/bom/evaluations/bom/" + bom).header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"mode\":\"ALL\"}")).andExpect(status().is2xxSuccessful()).andReturn());
        assertEquals(first.path("id"), second.path("id"));
        JsonNode detail = json(mockMvc.perform(get("/api/bom/cbom/applications/" + asset)
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals("NO_CRYPTO_EVIDENCE", detail.path("application").path("state").asText());
        assertEquals("CRYPTO_LIBRARIES_WITHOUT_CBOM", detail.path("application").path("noEvidenceReason").asText());
        assertEquals("UPGRADE_NEEDED", detail.path("application").path("libraryStatus").asText());
        assertEquals(0, detail.path("application").path("confidence").asInt());
        assertEquals(1, detail.path("libraries").size());
        assertEquals("1.70", detail.path("libraries").get(0).path("version").asText());
    }

    @Test
    void classicalWeaknessHasItsOwnPersistedStateFilterAndSummary() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String name = "classically-weak-" + UUID.randomUUID().toString().substring(0, 8);
        String bom = pushed(admin, cbom(name, alg("MD5", "hash")));
        UUID asset = assetOf(bom);
        JsonNode detail = json(mockMvc.perform(get("/api/bom/cbom/applications/" + asset)
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals("CLASSICALLY_WEAK", detail.path("application").path("state").asText());
        assertEquals(1, detail.path("application").path("weakAlgorithms").asInt());
        assertEquals(0, detail.path("application").path("vulnerableKeyEstablishment").asInt());
        assertEquals("WEAK_ALGORITHM", detail.path("blockers").get(0).path("kind").asText());
        JsonNode filtered = json(mockMvc.perform(get("/api/bom/cbom/applications?state=CLASSICALLY_WEAK&q=" + name)
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals(1, filtered.path("items").size());
        JsonNode summary = json(mockMvc.perform(get("/api/bom/cbom/applications/summary?q=" + name)
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals(1, summary.path("states").path("CLASSICALLY_WEAK").asInt());
        assertEquals(0, summary.path("states").path("QUANTUM_VULNERABLE").asInt());
    }

    @Test
    void anUncataloguedDeclaredCryptoLibraryRemainsVisibleAndBlocksReadiness() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String name = "unassessed-library-" + UUID.randomUUID().toString().substring(0, 8);
        String library = """
                {"type":"library","bom-ref":"lib:unassessed","name":"unassessed-test-library",
                 "version":"1.2.3","purl":"pkg:generic/unassessed-test-library@1.2.3",
                 "properties":[{"name":"scoutgrid:cbom:crypto-library","value":"true"}]}
                """;
        String bom = pushed(admin, cbom(name, alg("AES-256-GCM", "ae"), library));
        UUID asset = assetOf(bom);
        JsonNode detail = json(mockMvc.perform(get("/api/bom/cbom/applications/" + asset)
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals("INSUFFICIENT_EVIDENCE", detail.path("application").path("state").asText());
        assertEquals("UNKNOWN", detail.path("application").path("libraryStatus").asText());
        assertEquals(50, detail.path("completeness").asInt());
        assertEquals("unassessed-test-library", detail.path("libraries").get(0).path("library").asText());
        assertEquals("UNASSESSED_CRYPTO_LIBRARY", detail.path("blockers").get(0).path("kind").asText());
        assertEquals(2, inTenant(() -> jdbc.queryForObject("select count(*) from cbom_components where source_bom_id=?::uuid and active", Integer.class, bom)));
    }

    @Test
    void seededCatalogEntriesSettleProvidersByVersionAndKeepWrappersOpen() {
        var catalog = libraryCatalog.catalog();
        java.util.Map<String, String> expected = java.util.Map.ofEntries(
                java.util.Map.entry("pkg:pypi/cryptography@51.0.0", "OK"),
                java.util.Map.entry("pkg:pypi/cryptography@47.0.0", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:golang/github.com/cloudflare/circl@v1.6.5", "OK"),
                java.util.Map.entry("pkg:golang/github.com/cloudflare/circl@v1.3.9", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:github/open-quantum-safe/oqs-provider@0.12.0", "UNKNOWN"),
                java.util.Map.entry("pkg:maven/io.netty/netty-tcnative-boringssl-static@2.0.84.Final?classifier=linux-x86_64&type=jar", "UNKNOWN"),
                java.util.Map.entry("pkg:maven/io.netty/netty-tcnative-boringssl-static@2.0.66.Final?type=jar", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.79?type=jar", "OK"),
                java.util.Map.entry("pkg:npm/node-forge@1.4.0", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:maven/org.apache.sshd/sshd-core@2.14.0?type=jar", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:maven/org.apache.sshd/sshd-core@2.15.0?type=jar", "UNKNOWN"),
                java.util.Map.entry("pkg:maven/com.jcraft/jsch@0.1.54?type=jar", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:maven/org.apache.sshd/sshd-common@2.2.0?type=jar", "UNKNOWN"),
                java.util.Map.entry("pkg:maven/org.jasypt/jasypt@1.9.2?type=jar", "UNKNOWN"),
                java.util.Map.entry("pkg:maven/org.sonatype.plexus/plexus-cipher@1.7?type=jar", "UNKNOWN"),
                java.util.Map.entry("pkg:npm/%40peculiar/asn1-x509-post-quantum@2.11.0", "UNKNOWN"),
                java.util.Map.entry("pkg:golang/golang.org/x/crypto@v0.54.0", "UNKNOWN"),
                java.util.Map.entry("pkg:maven/com.nimbusds/nimbus-jose-jwt@10.9.1?type=jar", "UNKNOWN"),
                java.util.Map.entry("pkg:npm/%40noble/curves@1.2.0", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:npm/%40simplewebauthn/server@14.0.3", "UNKNOWN"),
                java.util.Map.entry("pkg:npm/%40simplewebauthn/server@13.2.0", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:npm/http-signature@1.4.0", "UNKNOWN"),
                java.util.Map.entry("pkg:maven/io.netty/netty-codec-native-quic@4.2.19.Final?classifier=linux-x86_64&type=jar", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:maven/io.netty/netty-codec-native-quic@4.2.22.Final?classifier=linux-x86_64&type=jar", "OK"),
                java.util.Map.entry("pkg:maven/io.netty/netty-codec-classes-quic@4.2.22.Final?type=jar", "UNKNOWN"),
                java.util.Map.entry("pkg:maven/io.netty/netty-tcnative-classes@2.0.86.Final?type=jar", "UNKNOWN"),
                java.util.Map.entry("pkg:generic/botan@3.6.1", "OK"),
                java.util.Map.entry("pkg:generic/botan@3.5.0", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:generic/node@24.7.0", "OK"),
                java.util.Map.entry("pkg:generic/node@22.20.0", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:generic/openssh@9.9p1", "OK"),
                java.util.Map.entry("pkg:generic/openssh@9.8p1", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:generic/nss@3.105", "OK"),
                java.util.Map.entry("pkg:generic/libgcrypt@1.11.0", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:github/microsoft/SymCrypt@v103.7.0", "OK"),
                java.util.Map.entry("pkg:generic/strongswan@6.2.0", "UNKNOWN"),
                java.util.Map.entry("pkg:generic/libssh@0.12.0", "OK"),
                java.util.Map.entry("pkg:maven/org.conscrypt/conscrypt-openjdk-uber@2.5.2", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:maven/org.conscrypt/conscrypt-android@2.6.0", "OK"),
                java.util.Map.entry("pkg:maven/org.bouncycastle/bcprov-lts8on@2.73.6", "UPGRADE_NEEDED"),
                java.util.Map.entry("pkg:maven/org.bouncycastle/bcprov-lts8on@2.73.7", "OK"),
                java.util.Map.entry("pkg:maven/org.bouncycastle/bctls-lts8on@2.73.7", "UPGRADE_NEEDED"));
        expected.forEach((purl, status) -> assertEquals(status, com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService
                .assess(purl, null, null, catalog, java.util.List.of()).orElseThrow().status().name(), purl));
        // A distribution's version carries backports, so its packages are not rated by the upstream version.
        assertTrue(com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService
                .assess("pkg:deb/debian/openssh-server@10.0p1-7", null, null, catalog, java.util.List.of()).isEmpty());
    }

    @Test
    void aLibraryWithOnlyKeyExchangeIsNotReadyForTheSignaturesTheApplicationTakesFromIt() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        for (boolean linked : new boolean[] {true, false}) for (String version : new String[] {"1.36.0", "1.40.0"}) {
            String name = "functions-" + UUID.randomUUID().toString().substring(0, 8);
            String document = cbom(name, alg("ML-KEM-768", "kem"), alg("ML-DSA-65", "signature"), "{\"type\":\"library\",\"bom-ref\":\"lib\""
                    + ",\"name\":\"aws-lc\",\"version\":\"" + version + "\",\"purl\":\"pkg:github/aws/aws-lc@" + version + "\"}");
            String links = "{\"ref\":\"app\",\"dependsOn\":[\"ML-KEM-768\",\"ML-DSA-65\",\"lib\"]},{\"ref\":\"lib\",\"provides\":[\"ML-KEM-768\""
                    + (linked ? ",\"ML-DSA-65\"" : "") + "]}";
            String bom = pushed(admin, document.substring(0, document.length() - 1) + ",\"dependencies\":[" + links + "]}");
            JsonNode detail = json(mockMvc.perform(get("/api/bom/cbom/applications/" + assetOf(bom))
                    .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
            boolean ready = version.equals("1.40.0");
            String text = linked + " " + version + " " + detail;
            assertEquals(ready ? "PQC_READY" : "INSUFFICIENT_EVIDENCE", detail.path("application").path("state").asText(), text);
            JsonNode library = detail.path("libraries").get(0);
            assertEquals("OK", library.path("keyEstablishment").path("status").asText(), text);
            assertEquals(ready ? "OK" : "UPGRADE_NEEDED", library.path("signature").path("status").asText(), text);
            assertEquals(linked ? 2 : 1, library.path("usedFor").size(), text);
            if (!ready) assertEquals(linked ? "LIBRARY_UPGRADE_NEEDED" : "LIBRARY_FUNCTION_NOT_SUPPORTED", detail.path("blockers").get(0).path("kind").asText(), text);
        }
    }

    @Test
    void unrecordedSignatureSupportHoldsBackReadinessButAddsNothingToAVulnerableSignature() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        for (String signature : new String[] {"ML-DSA-65", "RSA-2048"}) {
            String purl = "pkg:maven/io.netty/netty-codec-native-quic@4.2.22.Final";
            String bom = pushed(admin, cbom("unrecorded-" + UUID.randomUUID().toString().substring(0, 8), alg(signature, "signature"),
                    "{\"type\":\"library\",\"bom-ref\":\"quic\",\"name\":\"netty-codec-native-quic\",\"version\":\"4.2.22.Final\",\"purl\":\"" + purl + "\"}"));
            JsonNode detail = json(mockMvc.perform(get("/api/bom/cbom/applications/" + assetOf(bom))
                    .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
            boolean vulnerable = signature.startsWith("RSA");
            assertEquals(vulnerable ? "QUANTUM_VULNERABLE" : "INSUFFICIENT_EVIDENCE", detail.path("application").path("state").asText(), detail.toString());
            assertEquals(!vulnerable, detail.path("blockers").toString().contains("LIBRARY_FUNCTION_NOT_SUPPORTED"), detail.toString());
        }
    }

    @Test
    void aUsageReviewAppliesUntilWhatItDescribesChangesAndThenAsksForRenewal() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String bom = pushed(admin, cbom("review-" + UUID.randomUUID().toString().substring(0, 8), alg("RSA-2048", "signature"),
                "{\"type\":\"library\",\"bom-ref\":\"jws\",\"name\":\"jws\",\"version\":\"4.0.0\",\"purl\":\"pkg:npm/jws@4.0.0\"}"));
        UUID asset = assetOf(bom);
        var tenant = tenantService.getDefaultTenant();
        java.util.function.Function<String, UUID> component = type -> inTenant(() -> jdbc.queryForObject(
                "select id from cbom_components where source_bom_id = ?::uuid and asset_type = ?", UUID.class, bom, type));
        UUID library = component.apply("LIBRARY"), algorithm = component.apply("ALGORITHM");
        String checksum = inTenant(() -> jdbc.queryForObject("select checksum_sha256 from bom_ingestion_records where id = ?::uuid", String.class, bom));
        inTenant(() -> transactions.execute(tx -> assessments.assess(tenant, UUID.fromString(bom))));
        var review = new com.prototype.vulnwatch.service.cbom.CbomLibraryUsageReviewService.Review(UUID.fromString(bom), checksum,
                com.prototype.vulnwatch.service.cbom.CbomLibraryUsageReviewService.Usage.CLASSICAL_PUBLIC_KEY, "Signs tokens.",
                java.util.List.of(new com.prototype.vulnwatch.service.cbom.CbomLibraryUsageReviewService.Source("https://example.test/app", "a".repeat(40),
                        "src/sign.js", 3, "b".repeat(64))), java.util.List.of(algorithm));
        inTenant(() -> transactions.execute(tx -> { usageReviews.record(tenant, asset, library, review, "tester"); return 1; }));
        java.util.function.Supplier<com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.Assessment> rated =
                () -> inTenant(() -> readiness.recompute(tenant, asset)).libraries().get(0);
        assertEquals("USAGE_ASSESSED", rated.get().status().name());
        inTenant(() -> jdbc.update("update cbom_components set quantum_class = 'PQC' where id = ?", algorithm));
        var stale = rated.get();
        assertEquals("UNKNOWN", stale.status().name());
        assertTrue(stale.reason().contains("review the use again"), stale.reason());
        inTenant(() -> jdbc.update("update cbom_components set quantum_class = 'QUANTUM_VULNERABLE' where id = ?", algorithm));
        assertEquals("USAGE_ASSESSED", rated.get().status().name());
    }

    @Test
    void algorithmsALibraryOnlyProvidesBlockReadinessUntilSomethingUsesThem() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String library = """
                {"type":"library","bom-ref":"lib:oqs","name":"liboqs","version":"0.16.0",
                 "purl":"pkg:github/open-quantum-safe/liboqs@0.16.0"}
                """;
        String provides = "{\"ref\":\"lib:oqs\",\"provides\":[\"ML-KEM-768\",\"ML-DSA-65\",\"X25519\"]}";
        for (boolean used : new boolean[] {false, true}) {
            String name = "capability-" + used + "-" + UUID.randomUUID().toString().substring(0, 8);
            String root = "{\"ref\":\"app\",\"dependsOn\":[\"" + (used ? "ML-KEM-768" : "lib:oqs") + "\"]}";
            String document = cbom(name, alg("ML-KEM-768", "kem"), alg("ML-DSA-65", "signature"), alg("X25519", "key-agree"), library);
            String bom = pushed(admin, document.substring(0, document.length() - 1) + ",\"dependencies\":[" + root + "," + provides + "]}");
            JsonNode detail = json(mockMvc.perform(get("/api/bom/cbom/applications/" + assetOf(bom))
                    .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
            assertEquals(used ? "PQC_READY" : "INSUFFICIENT_EVIDENCE", detail.path("application").path("state").asText());
            assertEquals(used ? "" : "CAPABILITY_ONLY_EVIDENCE", detail.path("blockers").path(0).path("kind").asText());
            assertEquals(used ? 2 : 3, inTenant(() -> jdbc.queryForObject("select count(*) from cbom_relationships"
                    + " where source_bom_id = ?::uuid and relationship_type = 'LIBRARY_CAPABILITY'", Integer.class, bom)));
            // The offered X25519 is not a use, at upload and when the stored rows are evaluated again.
            assertEquals(0, inTenant(() -> openCryptoFindings(bom)));
            inTenant(() -> transactions.execute(tx -> ingestion.reevaluate(tenantService.getDefaultTenant(),
                    boms.findById(UUID.fromString(bom)).orElseThrow())));
            assertEquals(0, inTenant(() -> openCryptoFindings(bom)));
            assertEquals(used ? 2 : 3, detail.path("functionCounts").findValues("NOT_COUNTED").stream().mapToInt(JsonNode::asInt).sum());
        }
    }

    @Test
    void incompleteEvidenceIsPersistedAndFilterableWithoutChangingSourceRecords() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String name = "incomplete-" + UUID.randomUUID().toString().substring(0, 8);
        String bom = pushed(admin, cbom(name, alg("unclassified-test-asset", "other")));
        UUID asset = assetOf(bom);
        JsonNode detail = json(mockMvc.perform(get("/api/bom/cbom/applications/" + asset)
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals("INSUFFICIENT_EVIDENCE", detail.path("application").path("state").asText());
        assertEquals("UNKNOWN_CRYPTO_CLASSIFICATIONS", detail.path("blockers").get(0).path("kind").asText());
        assertEquals(1, detail.path("sourceBomIds").size());
        JsonNode filtered = json(mockMvc.perform(get("/api/bom/cbom/applications?state=INSUFFICIENT_EVIDENCE&q=" + name)
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals(1, filtered.path("items").size());
        JsonNode summary = json(mockMvc.perform(get("/api/bom/cbom/applications/summary?q=" + name)
                .header("Authorization", "Bearer " + admin)).andExpect(status().isOk()).andReturn());
        assertEquals(1, summary.path("states").path("INSUFFICIENT_EVIDENCE").asInt());
    }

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
    void frameworkCoverageReadsCurrentEvidenceAndChangesNothing() throws Exception {
        String admin = tokenFor("TENANT_ADMIN");
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        // ML-KEM-768 is a NIST standard that CNSA 2.0 does not accept; AES-128 separates them for symmetric use.
        Map<String, String[]> expected = new java.util.LinkedHashMap<>();
        expected.put(pushed(admin, cbom("fw-1024-" + suffix, alg("ML-KEM-1024", "kem"), alg("AES-256-GCM", "ae"))), new String[] {"ALIGNED", "ALIGNED"});
        expected.put(pushed(admin, cbom("fw-768-" + suffix, alg("ML-KEM-768", "kem"))), new String[] {"ALIGNED", "NOT_ALIGNED"});
        expected.put(pushed(admin, cbom("fw-aes128-" + suffix, alg("ML-KEM-1024", "kem"), alg("AES-128-GCM", "ae"))), new String[] {"ALIGNED", "NOT_ALIGNED"});
        expected.put(pushed(admin, cbom("fw-aes-" + suffix, alg("ML-KEM-1024", "kem"), alg("AES", "block-cipher"))), new String[] {"ALIGNED", "UNKNOWN"});
        expected.put(pushed(admin, cbom("fw-rsa-" + suffix, alg("RSA-2048", "signature"))), new String[] {"NOT_ALIGNED", "NOT_ALIGNED"});
        String stored = "select string_agg(r::text, '|' order by r.asset_id) from cbom_application_readiness r";
        String before = inTenant(() -> jdbc.queryForObject(stored, String.class));
        JsonNode coverage = json(mockMvc.perform(get("/api/bom/cbom/framework-coverage").header("Authorization", "Bearer " + tokenFor("SECURITY_ANALYST")))
                .andExpect(status().isOk()).andReturn());
        for (int i = 0; i < 2; i++) {
            JsonNode framework = coverage.path("frameworks").get(i);
            assertEquals(i == 0 ? "NIST" : "NSA", framework.path("name").asText());
            assertEquals(framework.path("total").asInt(), framework.path("aligned").asInt() + framework.path("notAligned").asInt() + framework.path("unknown").asInt());
            Map<String, JsonNode> results = new java.util.HashMap<>();
            framework.path("applications").forEach(a -> results.put(a.path("id").asText(), a));
            for (var entry : expected.entrySet()) {
                JsonNode result = results.get(assetOf(entry.getKey()).toString());
                assertEquals(entry.getValue()[i], result.path("result").asText(), framework.path("id").asText() + " " + result);
            }
        }
        assertEquals(before, inTenant(() -> jdbc.queryForObject(stored, String.class)));
        mockMvc.perform(get("/api/bom/cbom/framework-coverage")).andExpect(status().isUnauthorized());
        JsonNode rules = json(mockMvc.perform(get("/api/bom/cbom/governance/rules").header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk()).andReturn()).path("rules");
        rules.forEach(rule -> assertEquals(2, rule.path("frameworks").size(), rule.path("id").asText()));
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

    private Integer openCryptoFindings(String bom) {
        return jdbc.queryForObject("select count(*) from cbom_risk_findings r join cbom_components c on c.id = r.cbom_component_id"
                + " where c.source_bom_id = ?::uuid and r.status = 'OPEN'", Integer.class, bom);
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
