package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Table-driven checks of the packaged identity table: OIDs, 1.7 algorithm families and name variants. */
class CbomAlgorithmIdentityTest {

    private static final CbomAlgorithmIdentity TABLE = CbomRiskEngine.baseline().identity();

    @ParameterizedTest(name = "OID {0} -> {1}")
    @CsvSource({
            "1.2.840.113549.1.1.1,    RSA,             QUANTUM_VULNERABLE,     KEY_ESTABLISHMENT",
            "1.2.840.113549.1.1.11,   RSA,             QUANTUM_VULNERABLE,     SIGNATURE",
            "1.2.840.113549.1.1.5,    RSA with SHA-1,  CLASSICALLY_WEAK,       SIGNATURE",
            "1.2.840.10045.2.1,       ECDSA,           QUANTUM_VULNERABLE,     SIGNATURE",
            "1.3.101.110,             ECDH,            QUANTUM_VULNERABLE,     KEY_ESTABLISHMENT",
            "1.3.101.112,             EdDSA,           QUANTUM_VULNERABLE,     SIGNATURE",
            "2.16.840.1.101.3.4.4.2,  ML-KEM,          PQC,                    KEY_ESTABLISHMENT",
            "2.16.840.1.101.3.4.3.18, ML-DSA,          PQC,                    SIGNATURE",
            "2.16.840.1.101.3.4.3.20, SLH-DSA,         PQC,                    SIGNATURE",
            "2.16.840.1.101.3.4.1.46, AES,             QUANTUM_SAFE_SYMMETRIC, ENCRYPTION",
            "2.16.840.1.101.3.4.2.1,  SHA-2,           QUANTUM_SAFE_SYMMETRIC, HASH_MAC",
            "1.3.14.3.2.26,           SHA-1,           CLASSICALLY_WEAK,       HASH_MAC",
            "1.2.840.113549.2.5,      MD5,             CLASSICALLY_WEAK,       HASH_MAC",
            "1.2.840.113549.3.7,      3DES,            CLASSICALLY_WEAK,       ENCRYPTION",
    })
    void resolvesByOid(String oid, String family, CbomQuantumClass quantumClass, CbomCryptoFunctionClass function) {
        CbomComponent c = algorithm("unnamed");
        c.setOid(oid);
        var identity = TABLE.resolve(c).orElseThrow();
        assertThat(identity.family()).isEqualTo(family);
        assertThat(identity.baseClass()).isEqualTo(quantumClass);
        assertThat(identity.defaultFunction()).isEqualTo(function);
        assertThat(identity.matchedBy()).isEqualTo("OID");
    }

    @ParameterizedTest(name = "algorithmFamily {0} -> {1}")
    @CsvSource({
            "RSAES-OAEP,   RSA",
            "RSASSA-PSS,   RSA",
            "FFDH,         FFDH",
            "ML-KEM,       ML-KEM",
            "ML-DSA,       ML-DSA",
            "LMS,          LMS",
            "ChaCha20,     ChaCha20",
            "SHA-3,        SHA-3",
            "RC4,          RC4",
            "Argon2,       KDF",
    })
    void resolvesByAlgorithmFamily(String declared, String family) {
        CbomComponent c = algorithm("unnamed");
        c.setAlgorithmFamily(declared);
        var identity = TABLE.resolve(c).orElseThrow();
        assertThat(identity.family()).isEqualTo(family);
        assertThat(identity.matchedBy()).isEqualTo("algorithmFamily");
    }

    @ParameterizedTest(name = "name {0} -> {1} ({2})")
    @CsvSource(nullValues = "-", value = {
            "RSA-2048,                 RSA,           2048, -",
            "rsa2048,                  RSA,           2048, -",
            "RSA-OAEP-3072,            RSA,           3072, -",
            "sha256WithRSAEncryption,  RSA,           -,    -",
            "AES-256-GCM,              AES,           256,  -",
            "AES-128-CBC,              AES,           128,  -",
            "ChaCha20-Poly1305,        ChaCha20,      256,  -",
            "ECDH-P256,                ECDH,          -,    ECDH-P256",
            "X25519,                   ECDH,          -,    X25519",
            "X25519MLKEM768,           Hybrid ML-KEM, -,    -",
            "SecP256r1MLKEM768,        Hybrid ML-KEM, -,    -",
            "ML-KEM-768,               ML-KEM,        -,    -",
            "ML-DSA-65,                ML-DSA,        -,    -",
            "HMAC-SHA256,              MAC,           -,    -",
            "SHA-1,                    SHA-1,         -,    -",
            "3DES-EDE-CBC,             3DES,          -,    -",
            "ffdhe2048,                FFDH,          2048, -",
    })
    void resolvesByNormalisedName(String name, String family, Integer keySize, String curve) {
        var identity = TABLE.resolve(algorithm(name)).orElseThrow();
        assertThat(identity.family()).isEqualTo(family);
        assertThat(identity.keySize()).isEqualTo(keySize);
        assertThat(identity.curve()).isEqualTo(curve);
        assertThat(identity.matchedBy()).isEqualTo("name");
    }

    @Test
    void oidWinsOverFamilyAndNameAndDeclaredSizeWinsOverTheOidSize() {
        CbomComponent c = algorithm("SHA-1");
        c.setOid("2.16.840.1.101.3.4.4.2");
        c.setAlgorithmFamily("MD5");
        assertThat(TABLE.resolve(c).orElseThrow().family()).isEqualTo("ML-KEM");

        CbomComponent aes = algorithm("AES");
        aes.setOid("2.16.840.1.101.3.4.1.2");
        assertThat(TABLE.resolve(aes).orElseThrow().keySize()).isEqualTo(128);
        aes.setKeySize(96);
        assertThat(TABLE.resolve(aes).orElseThrow().keySize()).isEqualTo(96);
    }

    @Test
    void parameterSetIdentifierIsTheLastResortAndUnknownNamesResolveToNothing() {
        CbomComponent c = algorithm("vendor-secret-cipher");
        assertThat(TABLE.resolve(c)).isEmpty();
        c.setParameterSetIdentifier("ML-KEM-1024");
        assertThat(TABLE.resolve(c).orElseThrow().family()).isEqualTo("ML-KEM");
        assertThat(TABLE.resolveName("PSK")).isEmpty();
        assertThat(TABLE.resolveName(null)).isEmpty();
    }

    /** Names other tools write that the 2.1.0 table did not know, or read as something else. */
    @ParameterizedTest(name = "{0} (family {1}, curve {2}) -> {3}")
    @CsvSource(nullValues = "-", value = {
            "MLKEM768-X25519,            HPKE, -,       HYBRID",
            "X-Wing,                     HPKE, -,       HYBRID",
            "mlkem768x25519-sha256,      -,    -,       HYBRID",
            "mlkem768nistp256-sha256,    -,    -,       HYBRID",
            "mlkem1024nistp384-sha384,   -,    -,       HYBRID",
            "SecP384r1MLKEM1024,         -,    -,       HYBRID",
            "ssh-ed25519,                -,    -,       QUANTUM_VULNERABLE",
            "ecdsa-sha2-nistp256,        -,    -,       QUANTUM_VULNERABLE",
            "ssh-rsa,                    -,    -,       QUANTUM_VULNERABLE",
            "HashML-DSA-65-with-SHA512,  -,    -,       PQC",
            "HashML-DSA-87-with-SHA512,  ML-DSA, -,     PQC",
            "LMS_SHA256_M32_H10,         -,    -,       PQC",
            "XMSS-SHA2_10_256,           -,    -,       PQC",
            "Kyber768,                   -,    -,       PQC",
            "rsa-sha2-512,               -,    -,       QUANTUM_VULNERABLE",
            // A bare curve says neither signature nor key exchange.
            "EC-secp256r1,               -,    -,       UNKNOWN",
            "NTRU,                       -,    -,       UNKNOWN",
    })
    void classifiesNamesOtherToolsWrite(String name, String family, String curve, CbomQuantumClass expected) {
        CbomComponent c = algorithm(name);
        c.setAlgorithmFamily(family);
        c.setCurve(curve);
        var result = CbomQuantumClassifier.classifyOwn(c, TABLE);
        assertThat(result.quantumClass()).as(result.toString()).isEqualTo(expected);
        assertThat(result.conflicting()).isFalse();
    }

    @Test
    void aBareCurveWithAStatedUseIsQuantumVulnerable() {
        CbomComponent c = algorithm("EC-secp256r1");
        c.setCryptoFunctions(new String[] {"sign"});
        assertThat(CbomQuantumClassifier.classifyOwn(c, TABLE).quantumClass()).isEqualTo(CbomQuantumClass.QUANTUM_VULNERABLE);
    }

    @Test
    void readsCurveSizes() {
        assertThat(CbomAlgorithmIdentity.curveBits("P-256")).isEqualTo(256);
        assertThat(CbomAlgorithmIdentity.curveBits("secp384r1")).isEqualTo(384);
        assertThat(CbomAlgorithmIdentity.curveBits("prime192v1")).isEqualTo(192);
        assertThat(CbomAlgorithmIdentity.curveBits("brainpoolP256r1")).isEqualTo(256);
        assertThat(CbomAlgorithmIdentity.curveBits("X25519")).isEqualTo(255);
        assertThat(CbomAlgorithmIdentity.curveBits("Ed448")).isEqualTo(448);
        assertThat(CbomAlgorithmIdentity.curveBits("unnamed")).isNull();
        assertThat(CbomAlgorithmIdentity.curveBits(null)).isNull();
    }

    @Test
    void rejectsATableThatMapsOneKeyToTwoFamilies() {
        var a = new CbomAlgorithmIdentity.Entry("A", CbomQuantumClass.PQC, CbomCryptoFunctionClass.SIGNATURE, null, null,
                List.of(), List.of("1.2.3"), List.of("x"), Map.of());
        var b = new CbomAlgorithmIdentity.Entry("B", CbomQuantumClass.PQC, CbomCryptoFunctionClass.SIGNATURE, null, null,
                List.of(), List.of(), List.of("X"), Map.of());
        assertThatThrownBy(() -> new CbomAlgorithmIdentity(List.of(a, b)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("name x");
    }

    static CbomComponent algorithm(String name) {
        CbomComponent c = new CbomComponent();
        c.setAssetType(CbomAssetType.ALGORITHM);
        c.setComponentFingerprint("fp-" + name);
        c.setName(name);
        return c;
    }
}
