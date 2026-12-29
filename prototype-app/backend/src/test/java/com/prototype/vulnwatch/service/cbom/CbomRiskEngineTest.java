package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomRiskFinding;
import com.prototype.vulnwatch.domain.CbomRiskSeverity;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class CbomRiskEngineTest {

    private final CbomRiskEngine engine = new CbomRiskEngine(new ObjectMapper());
    private final CbomRiskEngine.RuleContext baseline = CbomRiskEngine.baseline();

    @Test
    void baselineIsPackageTwoWithItsRenamedRules() {
        assertThat(baseline.rulePackage().version()).isEqualTo("2.3.0");
        assertThat(baseline.rulePackage().rules()).extracting(CbomRulePackageRegistry.Rule::id)
                .contains("CBOM-WEAK-ALGORITHM", "CBOM-WEAK-KEY", "CBOM-PQC-TRANSITION", "CBOM-MATERIAL-EXPIRED")
                .doesNotContain("CBOM-WEAK-ALGO", "CBOM-RSA-SMALL-KEY", "CBOM-WEAK-CRYPTO");
    }

    @Test
    void quantumVulnerableSeverityFollowsTheFunction() {
        CbomComponent keyExchange = CbomQuantumClassifierTest.algorithm("ECDH");
        keyExchange.setCurve("P-256");
        CbomComponent signature = CbomQuantumClassifierTest.algorithm("ECDSA");
        signature.setCurve("P-256");
        CbomRiskFinding quantum = find(engine.evaluate(keyExchange, baseline).findings(), "CBOM-QUANTUM-VULNERABLE");
        assertThat(quantum.getSeverity()).isEqualTo(CbomRiskSeverity.HIGH);
        assertThat(find(engine.evaluate(signature, baseline).findings(), "CBOM-QUANTUM-VULNERABLE").getSeverity())
                .isEqualTo(CbomRiskSeverity.MEDIUM);
        assertThat(quantum.getRuleVersion()).isEqualTo("2");
        assertThat(quantum.getTitle()).isEqualTo("Quantum-vulnerable public-key cryptography");
    }

    @Test
    void theClassicalHalfOfAHybridRaisesNoQuantumFindingOfItsOwn() {
        CbomComponent hybrid = algorithm("X25519MLKEM768", null), half = algorithm("X25519", null);
        for (CbomComponent c : List.of(hybrid, half)) org.springframework.test.util.ReflectionTestUtils.setField(c, "id", java.util.UUID.randomUUID());
        for (String type : List.of(CbomRelationshipExtractor.HYBRID_PART, CbomRelationshipExtractor.DEPENDS_ON)) {
            var graph = new CbomComponentGraph(List.of(hybrid, half), java.util.Map.of(hybrid.getId(),
                    List.of(new CbomComponentGraph.Edge(half.getId(), type))));
            assertThat(engine.evaluate(half, graph, baseline).findings()).hasSize(CbomRelationshipExtractor.HYBRID_PART.equals(type) ? 0 : 1);
        }
    }

    @Test
    void weakAlgorithmsAndSafeAlgorithms() {
        assertThat(ruleIds(algorithm("MD5", null))).containsExactly("CBOM-WEAK-ALGORITHM");
        assertThat(ruleIds(algorithm("3DES", null))).containsExactly("CBOM-WEAK-ALGORITHM");
        assertThat(ruleIds(algorithm("AES-256-GCM", null))).isEmpty();
        assertThat(ruleIds(algorithm("ML-KEM-768", null))).isEmpty();
        assertThat(ruleIds(algorithm("X25519MLKEM768", null))).isEmpty();
        assertThat(ruleIds(algorithm("Proprietary-X", null))).isEmpty();
    }

    @Test
    void weakKeyUsesTheTenantMinimumForRsaAndFixedFloorsForCurvesAndSymmetricKeys() {
        assertThat(ruleIds(algorithm("RSA", 1024))).contains("CBOM-WEAK-KEY", "CBOM-QUANTUM-VULNERABLE");
        assertThat(ruleIds(algorithm("RSA", 2048))).doesNotContain("CBOM-WEAK-KEY");
        assertThat(ruleIds(algorithm("AES", 64))).containsExactly("CBOM-WEAK-KEY");
        CbomComponent curve = algorithm("ECDSA", null);
        curve.setCurve("secp192r1");
        assertThat(ruleIds(curve)).contains("CBOM-WEAK-KEY");

        var strict = new CbomRiskEngine.RuleContext(new CbomRiskEngine.RuleParameters(3072, 30), baseline.rulePackage(), Set.of());
        List<CbomRiskFinding> findings = engine.evaluate(algorithm("RSA-2048", null), strict).findings();
        CbomRiskFinding weakKey = find(findings, "CBOM-WEAK-KEY");
        assertThat(weakKey.getDetail()).isEqualTo("RSA keys of 2048 bits are below the minimum of 3072 bits.");
        assertThat(weakKey.getRecommendation()).contains("RSA-3072");
    }

    @Test
    void certificateExpiryAndWeakSignatureReadTheReferencedAlgorithm() {
        assertThat(ruleIds(certificate(-1))).containsExactly("CBOM-CERT-EXPIRED");
        assertThat(ruleIds(certificate(89))).containsExactly("CBOM-CERT-EXPIRING");
        assertThat(ruleIds(certificate(91))).isEmpty();
        var strict = new CbomRiskEngine.RuleContext(new CbomRiskEngine.RuleParameters(2048, 30), baseline.rulePackage(), Set.of());
        assertThat(engine.evaluate(certificate(60), strict).findings()).isEmpty();

        var g = new CbomQuantumClassifierTest.Graph();
        CbomComponent signature = g.add(CbomQuantumClassifierTest.algorithm("sha1WithRSAEncryption"));
        CbomComponent cert = g.add(certificate(400));
        g.edge(cert, signature, CbomRelationshipExtractor.USES_ALGORITHM);
        var evaluation = engine.evaluate(cert, g.build(), baseline);
        assertThat(evaluation.findings()).extracting(CbomRiskFinding::getRuleId).containsExactly("CBOM-CERT-WEAK-SIGNATURE");
        assertThat(evaluation.classification().quantumClass().name()).isEqualTo("CLASSICALLY_WEAK");
    }

    @Test
    void protocolRulesCoverLegacyVersionsWeakSuitesAndTransition() {
        for (String legacy : new String[] {"1.0", "1.1", "TLSv1.0", "TLS 1.1", "tlsv1_1", "TLSv1"}) {
            assertThat(ruleIds(CbomQuantumClassifierTest.protocol(legacy, null))).as(legacy).containsExactly("CBOM-DEPRECATED-PROTOCOL");
        }
        assertThat(ruleIds(CbomQuantumClassifierTest.protocol("TLSv1.2", null))).isEmpty();
        CbomComponent ssl = CbomQuantumClassifierTest.protocol("3.0", null);
        ssl.setComponentType("ssl");
        assertThat(ruleIds(ssl)).containsExactly("CBOM-DEPRECATED-PROTOCOL");
        assertThat(ruleIds(CbomQuantumClassifierTest.protocol("1.2", "[{\"name\":\"TLS_RSA_WITH_3DES_EDE_CBC_SHA\"}]")))
                .containsExactly("CBOM-DEPRECATED-PROTOCOL");
        assertThat(ruleIds(CbomQuantumClassifierTest.protocol("1.3", null))).isEmpty();

        var g = new CbomQuantumClassifierTest.Graph();
        CbomComponent tls = g.add(CbomQuantumClassifierTest.protocol("1.3", null));
        CbomComponent hybrid = g.add(CbomQuantumClassifierTest.algorithm("X25519MLKEM768"));
        CbomComponent classical = g.add(CbomQuantumClassifierTest.algorithm("X25519"));
        g.edge(tls, hybrid, CbomRelationshipExtractor.USES_ALGORITHM);
        g.edge(tls, classical, CbomRelationshipExtractor.USES_ALGORITHM);
        assertThat(engine.evaluate(tls, g.build(), baseline).findings()).extracting(CbomRiskFinding::getRuleId)
                .containsExactly("CBOM-PQC-TRANSITION");
    }

    @Test
    void aFindingKeepsItsIdentityWhateverOrderTheRelationshipsAreReadIn() {
        var g = new CbomQuantumClassifierTest.Graph();
        CbomComponent tls = g.add(CbomQuantumClassifierTest.protocol("1.3", null));
        List<CbomComponent> all = new java.util.ArrayList<>(List.of(tls));
        List<com.prototype.vulnwatch.domain.CbomRelationship> uses = new java.util.ArrayList<>();
        for (String name : List.of("X25519", "SecP256r1MLKEM768", "ML-KEM-768", "X25519MLKEM768", "secp384r1")) {
            CbomComponent option = g.add(CbomQuantumClassifierTest.algorithm(name));
            all.add(option);
            var edge = new com.prototype.vulnwatch.domain.CbomRelationship();
            edge.setSourceType("COMPONENT");
            edge.setSourceId(tls.getId());
            edge.setTargetType("COMPONENT");
            edge.setTargetId(option.getId());
            edge.setRelationshipType(CbomRelationshipExtractor.USES_ALGORITHM);
            uses.add(edge);
        }
        Set<String> fingerprints = new java.util.HashSet<>();
        for (int rotation = 0; rotation < uses.size(); rotation++) {
            java.util.Collections.rotate(uses, 1);
            fingerprints.add(find(engine.evaluate(tls, CbomComponentGraph.of(all, uses), baseline).findings(),
                    "CBOM-PQC-TRANSITION").getFindingFingerprint());
        }
        assertThat(fingerprints).hasSize(1);
    }

    @Test
    void anAlgorithmALibraryMerelyOffersRaisesNoFindingUntilItIsUsed() {
        CbomComponent offered = algorithm("RSA-2048", null);
        org.springframework.test.util.ReflectionTestUtils.setField(offered, "id", java.util.UUID.randomUUID());
        var edge = new com.prototype.vulnwatch.domain.CbomRelationship();
        edge.setSourceType("ASSET");
        edge.setSourceId(java.util.UUID.randomUUID());
        edge.setTargetType("COMPONENT");
        edge.setTargetId(offered.getId());

        edge.setRelationshipType(CbomRelationshipExtractor.LIBRARY_CAPABILITY);
        var result = engine.evaluate(offered, CbomComponentGraph.of(List.of(offered), List.of(edge)), baseline);
        assertThat(result.findings()).isEmpty();
        assertThat(result.classification().quantumClass()).isEqualTo(com.prototype.vulnwatch.domain.CbomQuantumClass.QUANTUM_VULNERABLE);

        edge.setRelationshipType(CbomRelationshipExtractor.APPLICATION_USES);
        assertThat(engine.evaluate(offered, CbomComponentGraph.of(List.of(offered), List.of(edge)), baseline).findings())
                .extracting(CbomRiskFinding::getRuleId).containsExactly("CBOM-QUANTUM-VULNERABLE");
    }

    @Test
    void materialRules() {
        CbomComponent compromised = material("signing key", "private-key");
        compromised.setState("compromised");
        compromised.setUsedIn("payments");
        assertThat(ruleIds(compromised)).containsExactly("CBOM-MATERIAL-COMPROMISED");

        CbomComponent expired = material("old key", "secret-key");
        expired.setNotAfter(LocalDate.now().minusDays(1));
        expired.setUsedIn("api");
        assertThat(ruleIds(expired)).containsExactly("CBOM-MATERIAL-EXPIRED");

        CbomComponent env = material("api token", "token");
        env.setStorageLocation("env://API_TOKEN");
        assertThat(ruleIds(env)).containsExactlyInAnyOrder("CBOM-SECRET-ENV-STORAGE", "CBOM-MISSING-USAGE");

        // Key material declares its own size; the algorithm comes from algorithmRef.
        var g = new CbomQuantumClassifierTest.Graph();
        CbomComponent rsa = g.add(CbomQuantumClassifierTest.algorithm("RSA"));
        CbomComponent key = g.add(material("rsa key", "private-key"));
        key.setKeySize(1024);
        key.setUsedIn("legacy");
        g.edge(key, rsa, CbomRelationshipExtractor.USES_ALGORITHM);
        assertThat(engine.evaluate(key, g.build(), baseline).findings()).extracting(CbomRiskFinding::getRuleId)
                .containsExactly("CBOM-WEAK-KEY");
    }

    @Test
    void aTenantCanSwitchAnyRuleOff() {
        CbomComponent env = material("api token", "token");
        env.setStorageLocation("env://API_TOKEN");
        env.setState("compromised");
        var disabled = new CbomRiskEngine.RuleContext(CbomRiskEngine.DEFAULTS, baseline.rulePackage(),
                Set.of("CBOM-SECRET-ENV-STORAGE", "CBOM-MISSING-USAGE", "CBOM-MATERIAL-COMPROMISED"));
        assertThat(ruleIds(env)).contains("CBOM-MATERIAL-COMPROMISED");
        assertThat(engine.evaluate(env, disabled).findings()).isEmpty();
        assertThat(disabled.runs("CBOM-SECRET-ENV-STORAGE")).isFalse();
        assertThat(disabled.runs("CBOM-MATERIAL-COMPROMISED")).isFalse();
        assertThat(disabled.runs("CBOM-WEAK-KEY")).isTrue();
        assertThat(disabled.runs("CBOM-NOT-IN-PACKAGE")).isFalse();
    }

    @Test
    void findingsAreDeduplicatedAndLibrariesRaiseNothing() {
        CbomComponent library = CbomQuantumClassifierTest.component("openssl", CbomAssetType.LIBRARY);
        assertThat(engine.evaluate(library, baseline).findings()).isEmpty();
        CbomComponent suites = CbomQuantumClassifierTest.protocol("1.2",
                "[{\"name\":\"TLS_RSA_WITH_RC4_128_SHA\"},{\"name\":\"TLS_RSA_WITH_RC4_128_SHA\"}]");
        assertThat(ruleIds(suites)).containsExactly("CBOM-DEPRECATED-PROTOCOL");
    }

    private List<String> ruleIds(CbomComponent c) {
        return engine.evaluate(c, baseline).findings().stream().map(CbomRiskFinding::getRuleId).toList();
    }

    private static CbomRiskFinding find(List<CbomRiskFinding> findings, String ruleId) {
        return findings.stream().filter(f -> f.getRuleId().equals(ruleId)).findFirst().orElseThrow();
    }

    private static CbomComponent algorithm(String name, Integer keySize) {
        CbomComponent c = CbomQuantumClassifierTest.algorithm(name);
        c.setKeySize(keySize);
        return c;
    }

    private static CbomComponent material(String name, String type) {
        return CbomQuantumClassifierTest.material(name, type);
    }

    private static CbomComponent certificate(int daysToExpiry) {
        CbomComponent c = CbomQuantumClassifierTest.component("edge certificate " + daysToExpiry, CbomAssetType.CERTIFICATE);
        c.setNotAfter(LocalDate.now().plusDays(daysToExpiry));
        return c;
    }
}
