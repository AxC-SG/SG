package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.test.util.ReflectionTestUtils;

class CbomQuantumClassifierTest {

    private static final CbomAlgorithmIdentity TABLE = CbomRiskEngine.baseline().identity();

    @ParameterizedTest(name = "{0} -> {3}")
    @CsvSource(nullValues = "-", value = {
            // Classical public key: vulnerable at or above the floors, weak below them.
            "RSA-2048,       -,            -,          QUANTUM_VULNERABLE",
            "RSA-2047,       -,            -,          CLASSICALLY_WEAK",
            "RSA,            1024,         -,          CLASSICALLY_WEAK",
            "ffdhe2048,      -,            -,          QUANTUM_VULNERABLE",
            "ECDSA,          -,            P-256,      QUANTUM_VULNERABLE",
            "ECDSA,          -,            secp224r1,  QUANTUM_VULNERABLE",
            "ECDSA,          -,            prime192v1, CLASSICALLY_WEAK",
            "X25519,         -,            -,          QUANTUM_VULNERABLE",
            "Ed25519,        -,            -,          QUANTUM_VULNERABLE",
            // Hybrid and post-quantum.
            "X25519MLKEM768, -,            -,          HYBRID",
            // The same hybrids as other tools spell them, whichever half comes first.
            "Kyber768-X25519,     -,       -,          HYBRID",
            "mldsa44_ed25519,     -,       -,          HYBRID",
            "x25519_mlkem512,     -,       -,          HYBRID",
            "x448_mlkem768,       -,       -,          HYBRID",
            "Ed25519-Dilithium2,  -,       -,          HYBRID",
            "X-Wing,              -,       -,          HYBRID",
            "P256Kyber768Draft00, -,       -,          HYBRID",
            "p384_mlkem768,       -,       -,          HYBRID",
            "SecP256r1MLKEM512,   -,       -,          HYBRID",
            "p521_mlkem1024,      -,       -,          HYBRID",
            "bp256_mlkem512,      -,       -,          HYBRID",
            "bp512_mlkem1024,     -,       -,          HYBRID",
            "x25519_bikel1,       -,       -,          HYBRID",
            "x448_bikel3,         -,       -,          HYBRID",
            "p256_bikel1,         -,       -,          HYBRID",
            "bikel1,              -,       -,          UNKNOWN",
            "rsa3072_mldsa44,     -,       -,          HYBRID",
            // One half alone is not a hybrid, and digest names are not a classical half.
            "SPHINCS+-SHA2-256f,  -,       -,          PQC",
            "SLH-DSA-SHAKE-256s,  -,       -,          PQC",
            "HashML-DSA-65-with-SHA512, -, -,          UNKNOWN",
            "Dilithium3,          -,       -,          PQC",
            // Spellings of OpenSSL providers and liboqs.
            "slhdsasha2128s,      -,       -,          PQC",
            "slhdsashake256f,     -,       -,          PQC",
            "falconpadded512,     -,       -,          PQC",
            "frodo640aes,         -,       -,          PQC",
            "efrodo1344shake,     -,       -,          PQC",
            "FrodoKEM-976-SHAKE,  -,       -,          PQC",
            "p256_frodo640aes,    -,       -,          HYBRID",
            // Candidates without a standard, and generators that name no algorithm, stay undecided.
            "mayo1,               -,       -,          UNKNOWN",
            "CROSSrsdp128balanced, -,      -,          UNKNOWN",
            "PRNG,                -,       -,          UNKNOWN",
            "NATIVEPRNG,          -,       -,          UNKNOWN",
            "RIPEMD-128,          -,       -,          CLASSICALLY_WEAK",
            "RIPEMD-160,          -,       -,          QUANTUM_SAFE_SYMMETRIC",
            "Fernet,              -,       -,          QUANTUM_SAFE_SYMMETRIC",
            "ECDH-P256,           -,       -,          QUANTUM_VULNERABLE",
            "ML-KEM-768,     -,            -,          PQC",
            "ML-DSA-87,      -,            -,          PQC",
            "SLH-DSA,        -,            -,          PQC",
            // Symmetric: safe at 128 bits and above, weak below.
            "AES-128-GCM,    -,            -,          QUANTUM_SAFE_SYMMETRIC",
            "AES-256-GCM,    -,            -,          QUANTUM_SAFE_SYMMETRIC",
            "AES,            96,           -,          CLASSICALLY_WEAK",
            "AES,            -,            -,          QUANTUM_SAFE_SYMMETRIC",
            "SHA-256,        -,            -,          QUANTUM_SAFE_SYMMETRIC",
            "HMAC-SHA1,      -,            -,          QUANTUM_SAFE_SYMMETRIC",
            // Broken today.
            "SHA-1,          -,            -,          CLASSICALLY_WEAK",
            "MD5,            -,            -,          CLASSICALLY_WEAK",
            "3DES,           -,            -,          CLASSICALLY_WEAK",
            "RC4,            -,            -,          CLASSICALLY_WEAK",
            // Not in the identity table: nothing is guessed.
            "Proprietary-X,  -,            -,          UNKNOWN",
    })
    void classifiesAlgorithmsByIdentityAndSize(String name, Integer keySize, String curve, CbomQuantumClass expected) {
        CbomComponent c = algorithm(name);
        c.setKeySize(keySize);
        c.setCurve(curve);
        assertThat(CbomQuantumClassifier.classifyOwn(c, TABLE).quantumClass()).isEqualTo(expected);
    }

    @Test
    void aHybridNameTakesTheFunctionAndFamilyOfItsPostQuantumHalf() {
        var kem = CbomQuantumClassifier.classifyOwn(algorithm("x25519_mlkem512"), TABLE);
        assertThat(kem.function()).isEqualTo(CbomCryptoFunctionClass.KEY_ESTABLISHMENT);
        assertThat(kem.identity().family()).isEqualTo("Hybrid ML-KEM");
        var signature = CbomQuantumClassifier.classifyOwn(algorithm("mldsa44_ed25519"), TABLE);
        assertThat(signature.function()).isEqualTo(CbomCryptoFunctionClass.SIGNATURE);
        assertThat(signature.identity().family()).isEqualTo("Hybrid ML-DSA");
    }

    @Test
    void draftAndLatticeAlgorithmsAreNamedAsWhatTheyAre() {
        assertThat(TABLE.resolveName("Kyber768").orElseThrow().family()).isEqualTo("Kyber (pre-standard ML-KEM)");
        assertThat(TABLE.resolveName("Dilithium3").orElseThrow().family()).isEqualTo("Dilithium (pre-standard ML-DSA)");
        assertThat(TABLE.resolveName("ML-KEM-768").orElseThrow().family()).isEqualTo("ML-KEM");
        assertThat(TABLE.resolveName("X25519Kyber768Draft00").orElseThrow().family()).isEqualTo("Hybrid Kyber (pre-standard ML-KEM)");
        assertThat(TABLE.resolveName("FrodoKEM-640-AES").orElseThrow().family()).isEqualTo("FrodoKEM");
        assertThat(TABLE.resolveName("HQC-128").orElseThrow().family()).isEqualTo("Code-based KEM");
        CbomComponent ripemd = algorithm("RIPEMD-128");
        ripemd.setAlgorithmFamily("RIPEMD");
        assertThat(CbomQuantumClassifier.classifyOwn(ripemd, TABLE).quantumClass()).isEqualTo(CbomQuantumClass.CLASSICALLY_WEAK);
    }

    @Test
    void functionComesFromThePrimitiveThenCryptoFunctionsThenTheIdentity() {
        CbomComponent rsa = algorithm("RSA-3072");
        assertThat(CbomQuantumClassifier.classifyOwn(rsa, TABLE).function()).isEqualTo(CbomCryptoFunctionClass.KEY_ESTABLISHMENT);
        rsa.setPrimitive("signature");
        assertThat(CbomQuantumClassifier.classifyOwn(rsa, TABLE).function()).isEqualTo(CbomCryptoFunctionClass.SIGNATURE);
        CbomComponent viaFunctions = algorithm("RSA-3072");
        viaFunctions.setCryptoFunctions(new String[] {"sign", "verify"});
        assertThat(CbomQuantumClassifier.classifyOwn(viaFunctions, TABLE).function()).isEqualTo(CbomCryptoFunctionClass.SIGNATURE);
        CbomComponent kem = algorithm("Unlisted KEM");
        kem.setCryptoFunctions(new String[] {"encapsulate"});
        var unknown = CbomQuantumClassifier.classifyOwn(kem, TABLE);
        assertThat(unknown.quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
        assertThat(unknown.function()).isEqualTo(CbomCryptoFunctionClass.KEY_ESTABLISHMENT);
    }

    @Test
    void certificateTakesTheWorstOfItsSignatureAlgorithmAndPublicKey() {
        Graph g = new Graph();
        CbomComponent signature = g.add(algorithm("sha256WithRSAEncryption"));
        CbomComponent keyAlgorithm = g.add(algorithm("ML-DSA-65"));
        CbomComponent key = g.add(material("leaf key", "public-key"));
        CbomComponent cert = g.add(component("leaf", CbomAssetType.CERTIFICATE));
        g.edge(cert, signature, CbomRelationshipExtractor.USES_ALGORITHM);
        g.edge(cert, key, CbomRelationshipExtractor.CERTIFIES_KEY);
        g.edge(key, keyAlgorithm, CbomRelationshipExtractor.USES_ALGORITHM);

        var result = CbomQuantumClassifier.classify(cert, g.build(), TABLE);
        assertThat(result.quantumClass()).isEqualTo(CbomQuantumClass.QUANTUM_VULNERABLE);
        assertThat(result.function()).isEqualTo(CbomCryptoFunctionClass.SIGNATURE);
        assertThat(result.reason()).startsWith("Uses sha256WithRSAEncryption");
        assertThat(CbomQuantumClassifier.classify(key, g.build(), TABLE).quantumClass()).isEqualTo(CbomQuantumClass.PQC);
        // Without references the certificate is undecided.
        assertThat(CbomQuantumClassifier.classify(cert, CbomComponentGraph.EMPTY, TABLE).quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
    }

    @Test
    void keyMaterialFollowsItsAlgorithmAndSymmetricMaterialIsSafe() {
        Graph g = new Graph();
        CbomComponent aes = g.add(algorithm("AES-256-GCM"));
        CbomComponent unknown = g.add(algorithm("Proprietary-X"));
        CbomComponent key = g.add(material("data key", "secret-key"));
        CbomComponent wrapped = g.add(material("wrapped key", "private-key"));
        g.edge(wrapped, aes, CbomRelationshipExtractor.USES_ALGORITHM);
        g.edge(wrapped, unknown, CbomRelationshipExtractor.USES_ALGORITHM);
        assertThat(CbomQuantumClassifier.classify(key, g.build(), TABLE).quantumClass()).isEqualTo(CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC);
        // A safe result stands only when every referenced algorithm is decided.
        assertThat(CbomQuantumClassifier.classify(wrapped, g.build(), TABLE).quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
        assertThat(CbomQuantumClassifier.classify(material("orphan", "private-key"), CbomComponentGraph.EMPTY, TABLE)
                .quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
    }

    @Test
    void protocolIsDecidedByItsKeyExchange() {
        CbomComponent classical = protocol("1.2", "[{\"name\":\"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\"}]");
        assertThat(CbomQuantumClassifier.classify(classical, CbomComponentGraph.EMPTY, TABLE).quantumClass())
                .isEqualTo(CbomQuantumClass.QUANTUM_VULNERABLE);

        CbomComponent weak = protocol("1.2", "[{\"name\":\"TLS_RSA_WITH_RC4_128_SHA\"}]");
        var weakResult = CbomQuantumClassifier.classify(weak, CbomComponentGraph.EMPTY, TABLE);
        assertThat(weakResult.quantumClass()).isEqualTo(CbomQuantumClass.CLASSICALLY_WEAK);
        assertThat(weakResult.weakCipherSuites()).containsExactly("TLS_RSA_WITH_RC4_128_SHA");

        // A TLS 1.3 suite names no key exchange: undecided until a group is referenced.
        Graph g = new Graph();
        CbomComponent tls13 = g.add(protocol("1.3", "[{\"name\":\"TLS_AES_128_GCM_SHA256\"}]"));
        assertThat(CbomQuantumClassifier.classify(tls13, g.build(), TABLE).quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
        CbomComponent hybrid = g.add(algorithm("X25519MLKEM768"));
        g.edge(tls13, hybrid, CbomRelationshipExtractor.USES_ALGORITHM);
        var hybridOnly = CbomQuantumClassifier.classify(tls13, g.build(), TABLE);
        assertThat(hybridOnly.quantumClass()).isEqualTo(CbomQuantumClass.HYBRID);
        assertThat(hybridOnly.transitional()).isFalse();

        CbomComponent x25519 = g.add(algorithm("X25519"));
        g.edge(tls13, x25519, CbomRelationshipExtractor.USES_ALGORITHM);
        var mixed = CbomQuantumClassifier.classify(tls13, g.build(), TABLE);
        assertThat(mixed.quantumClass()).isEqualTo(CbomQuantumClass.QUANTUM_VULNERABLE);
        assertThat(mixed.transitional()).isTrue();
        assertThat(mixed.reason()).contains("X25519MLKEM768").contains("X25519");
    }

    @Test
    void librariesAreLeftToTheCatalog() {
        var result = CbomQuantumClassifier.classifyOwn(component("openssl", CbomAssetType.LIBRARY), TABLE);
        assertThat(result.quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
        assertThat(result.reason()).contains("library catalog");
    }

    @Test
    void referenceCyclesTerminate() {
        Graph g = new Graph();
        CbomComponent a = g.add(material("a", "private-key"));
        CbomComponent b = g.add(material("b", "private-key"));
        g.edge(a, b, CbomRelationshipExtractor.USES_ALGORITHM);
        g.edge(b, a, CbomRelationshipExtractor.USES_ALGORITHM);
        assertThat(CbomQuantumClassifier.classify(a, g.build(), TABLE).quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
    }

    @Test
    void unreadableCipherSuitesDeclareNothing() {
        assertThat(CbomQuantumClassifier.cipherSuiteNames("not json")).isEmpty();
        assertThat(CbomQuantumClassifier.cipherSuiteNames(null)).isEmpty();
        assertThat(CbomQuantumClassifier.cipherSuiteNames("[{\"name\":\" A \"},{\"identifiers\":[]}]")).containsExactly("A");
    }

    /** Builds components with ids and the component edges between them. */
    static final class Graph {
        private final List<CbomComponent> components = new ArrayList<>();
        private final Map<UUID, List<CbomComponentGraph.Edge>> edges = new HashMap<>();

        CbomComponent add(CbomComponent c) {
            ReflectionTestUtils.setField(c, "id", UUID.randomUUID());
            components.add(c);
            return c;
        }

        void edge(CbomComponent from, CbomComponent to, String type) {
            edges.computeIfAbsent(from.getId(), k -> new ArrayList<>()).add(new CbomComponentGraph.Edge(to.getId(), type));
        }

        CbomComponentGraph build() {
            return new CbomComponentGraph(components, edges);
        }
    }

    static CbomComponent algorithm(String name) {
        return component(name, CbomAssetType.ALGORITHM);
    }

    static CbomComponent material(String name, String type) {
        CbomComponent c = component(name, CbomAssetType.RELATED_CRYPTO_MATERIAL);
        c.setComponentType(type);
        return c;
    }

    static CbomComponent protocol(String version, String suites) {
        CbomComponent c = component("TLS " + version, CbomAssetType.PROTOCOL);
        c.setComponentType("tls");
        c.setProtocolVersion(version);
        c.setCipherSuites(suites);
        return c;
    }

    static CbomComponent component(String name, CbomAssetType type) {
        CbomComponent c = new CbomComponent();
        c.setAssetType(type);
        c.setComponentFingerprint("fp-" + name);
        c.setName(name);
        return c;
    }
}
