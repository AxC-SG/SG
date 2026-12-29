package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.AlgorithmReview;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Key exchange and signatures a protocol declares: TLS groups, TLS signature schemes and IKEv2 transforms. */
class CbomProtocolDetailsTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final CbomRulePackageRegistry REGISTRY = new CbomRulePackageRegistry(MAPPER, "classpath:cbom-rules/index.json", "");
    private static final CbomRulePackageRegistry.RulePackage RULES = REGISTRY.find("scoutgrid-baseline", "2.3.0").orElseThrow();
    private static final CbomAlgorithmIdentity TABLE = RULES.identity();

    /** Names from the IANA TLS Supported Groups and SignatureScheme registries. */
    @ParameterizedTest(name = "{0} {1} -> {2}")
    @CsvSource({
            "tlsGroups, secp256r1, QUANTUM_VULNERABLE", "tlsGroups, secp521r1, QUANTUM_VULNERABLE", "tlsGroups, x25519, QUANTUM_VULNERABLE",
            "tlsGroups, x448, QUANTUM_VULNERABLE", "tlsGroups, ffdhe3072, QUANTUM_VULNERABLE",
            "tlsGroups, brainpoolP256r1tls13, QUANTUM_VULNERABLE", "tlsGroups, secp192r1, CLASSICALLY_WEAK",
            "tlsGroups, X25519MLKEM768, HYBRID", "tlsGroups, SecP256r1MLKEM768, HYBRID", "tlsGroups, SecP384r1MLKEM1024, HYBRID",
            "tlsGroups, MLKEM512, PQC", "tlsGroups, MLKEM1024, PQC", "tlsGroups, FutureGroup9, UNKNOWN",
            "tlsSignatureSchemes, rsa_pkcs1_sha256, QUANTUM_VULNERABLE", "tlsSignatureSchemes, rsa_pss_rsae_sha512, QUANTUM_VULNERABLE",
            "tlsSignatureSchemes, rsa_pss_pss_sha384, QUANTUM_VULNERABLE", "tlsSignatureSchemes, ecdsa_secp256r1_sha256, QUANTUM_VULNERABLE",
            "tlsSignatureSchemes, ecdsa_brainpoolP256r1tls13_sha256, QUANTUM_VULNERABLE", "tlsSignatureSchemes, ed25519, QUANTUM_VULNERABLE",
            "tlsSignatureSchemes, ed448, QUANTUM_VULNERABLE", "tlsSignatureSchemes, rsa_pkcs1_sha1, CLASSICALLY_WEAK",
            "tlsSignatureSchemes, ecdsa_sha1, CLASSICALLY_WEAK", "tlsSignatureSchemes, mldsa65, PQC", "tlsSignatureSchemes, mldsa87, PQC",
            "tlsSignatureSchemes, slhdsa_sha2_128s, PQC", "tlsSignatureSchemes, slhdsa_shake_256f, PQC",
            "tlsSignatureSchemes, some_future_scheme, UNKNOWN"})
    void readsTheIanaTlsNames(String field, String name, CbomQuantumClass expected) {
        CbomComponent protocol = tls("tlsGroups".equals(field) ? List.of(name) : List.of(), "tlsGroups".equals(field) ? List.of() : List.of(name));
        var options = "tlsGroups".equals(field) ? CbomProtocolDetails.keyExchanges(protocol, TABLE) : CbomProtocolDetails.authentications(protocol, TABLE);
        assertThat(options).singleElement().satisfies(option -> {
            assertThat(option.name()).isEqualTo(name);
            assertThat(option.quantumClass()).as(option.toString()).isEqualTo(expected);
        });
    }

    @ParameterizedTest(name = "IKE group {0} -> {1}")
    @CsvSource({"1, CLASSICALLY_WEAK", "2, CLASSICALLY_WEAK", "5, CLASSICALLY_WEAK", "14, QUANTUM_VULNERABLE", "18, QUANTUM_VULNERABLE",
            "19, QUANTUM_VULNERABLE", "20, QUANTUM_VULNERABLE", "21, QUANTUM_VULNERABLE", "22, CLASSICALLY_WEAK", "24, QUANTUM_VULNERABLE",
            "25, CLASSICALLY_WEAK", "26, QUANTUM_VULNERABLE", "27, QUANTUM_VULNERABLE", "30, QUANTUM_VULNERABLE", "31, QUANTUM_VULNERABLE",
            "32, QUANTUM_VULNERABLE", "33, UNKNOWN", "35, PQC", "36, PQC", "37, PQC", "1031, UNKNOWN"})
    void readsTheIanaIkeGroupNumbers(int group, CbomQuantumClass expected) {
        assertThat(CbomProtocolDetails.keyExchanges(ike("{\"ke\":[{\"group\":" + group + "}]}"), TABLE)).singleElement()
                .satisfies(option -> assertThat(option.quantumClass()).as(option.toString()).isEqualTo(expected));
    }

    @Test
    void anIkeEndpointIsJudgedByEveryTransformItAllows() {
        CbomComponent mixed = ike("{\"ke\":[{\"group\":31},{\"group\":36},{\"group\":0}],\"auth\":[{\"name\":\"RSA Digital Signature\"},"
                + "{\"name\":\"Shared Key Message Integrity Code\"},{\"name\":\"ECDSA with SHA-256 on the P-256 curve\"},{\"name\":\"Digital Signature\"}]}");
        var result = CbomQuantumClassifier.classifyOwn(mixed, TABLE);
        assertThat(result.quantumClass()).isEqualTo(CbomQuantumClass.QUANTUM_VULNERABLE);
        assertThat(result.transitional()).isTrue();
        assertThat(CbomProtocolDetails.authentications(mixed, TABLE)).extracting(CbomProtocolDetails.Option::quantumClass)
                .containsExactly(CbomQuantumClass.QUANTUM_VULNERABLE, CbomQuantumClass.QUANTUM_VULNERABLE, CbomQuantumClass.UNKNOWN);
        assertThat(CbomQuantumClassifier.classifyOwn(ike("{\"encr\":[{\"name\":\"ENCR_3DES\"}],\"ke\":[{\"group\":19}]}"), TABLE).weakCipherSuites())
                .containsExactly("ENCR_3DES");
        assertThat(CbomQuantumClassifier.classifyOwn(ike("{\"encr\":[{\"name\":\"ENCR_AES_GCM_16\",\"keyLength\":256}],\"ke\":[{\"group\":37}]}"), TABLE)
                .quantumClass()).isEqualTo(CbomQuantumClass.PQC);
    }

    @Test
    void aSupportedHybridCountsOnlyWhenNothingClassicalOrUnrecognisedIsLeft() {
        assertThat(classOf(List.of("X25519MLKEM768"))).isEqualTo(CbomQuantumClass.HYBRID);
        assertThat(classOf(List.of("GREASE_0x0A0A", "X25519MLKEM768"))).isEqualTo(CbomQuantumClass.HYBRID);
        assertThat(classOf(List.of("X25519MLKEM768", "x25519"))).isEqualTo(CbomQuantumClass.QUANTUM_VULNERABLE);
        assertThat(classOf(List.of("X25519MLKEM768", "FutureGroup9"))).isEqualTo(CbomQuantumClass.UNKNOWN);
        assertThat(classOf(List.of("FutureGroup9"))).isEqualTo(CbomQuantumClass.UNKNOWN);
        assertThat(classOf(List.of())).isEqualTo(CbomQuantumClass.UNKNOWN);
    }

    @Test
    void aHybridKeyExchangeDoesNotMakeTheSignaturesPostQuantum() {
        assertThat(review("NIST-IR-8547", tls(List.of("X25519MLKEM768"), List.of("rsa_pss_rsae_sha256", "ed25519"))).authentication())
                .isEqualTo(Map.of(CbomQuantumClass.QUANTUM_VULNERABLE, 1));
        assertThat(review("NIST-IR-8547", tls(List.of("X25519MLKEM768"), List.of("mldsa65", "ed25519"))).authentication())
                .isEqualTo(Map.of(CbomQuantumClass.QUANTUM_VULNERABLE, 1, CbomQuantumClass.PQC, 1));
        AlgorithmReview unknown = review("NIST-IR-8547", tls(List.of("X25519MLKEM768"), List.of("some_future_scheme")));
        assertThat(unknown.authentication()).isEqualTo(Map.of(CbomQuantumClass.UNKNOWN, 1));
        assertThat(unknown.unknownAuthentication()).containsExactly("TLS some_future_scheme");
        assertThat(review("NIST-IR-8547", tls(List.of("X25519MLKEM768"), List.of())).authentication()).isEmpty();
    }

    @Test
    void theProfileAlsoJudgesDeclaredOptions() {
        CbomComponent protocol = tls(List.of("SecP256r1MLKEM768", "MLKEM1024"), List.of("mldsa44"));
        assertThat(review("NIST-IR-8547", protocol).excluded()).isEmpty();
        assertThat(review("CNSA-2.0", protocol).excluded()).hasSize(2).allSatisfy(text -> assertThat(text).startsWith("TLS offers "))
                .anySatisfy(text -> assertThat(text).contains("SecP256r1MLKEM768")).anySatisfy(text -> assertThat(text).contains("mldsa44"));
    }

    @Test
    void aPinnedOlderPackageDoesNotReadProtocolDetails() {
        CbomAlgorithmIdentity old = REGISTRY.find("scoutgrid-baseline", "2.2.0").orElseThrow().identity();
        assertThat(old.protocolDetails()).isFalse();
        assertThat(CbomQuantumClassifier.classifyOwn(tls(List.of("X25519MLKEM768"), List.of()), old).quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
    }

    @Test
    void anOidGivenAsTheNameResolvesLikeAnOid() {
        CbomComponent rsa = new CbomComponent();
        rsa.setAssetType(CbomAssetType.ALGORITHM);
        rsa.setName("1.2.840.113549.1.1.1");
        assertThat(CbomQuantumClassifier.classifyOwn(rsa, TABLE).quantumClass()).isEqualTo(CbomQuantumClass.QUANTUM_VULNERABLE);
        rsa.setName("2.16.840.1.101.3.4.3.99");
        assertThat(CbomQuantumClassifier.classifyOwn(rsa, TABLE).quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
    }

    @Test
    void jsonAndXmlKeepTheSameDetails() throws Exception {
        String json = """
                {"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"type":"cryptographic-asset","bom-ref":"tls","name":"TLS",
                 "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3",
                  "cipherSuites":[{"name":"TLS_AES_128_GCM_SHA256","tlsGroups":["X25519MLKEM768","x25519"],"tlsSignatureSchemes":["mldsa65"]}],
                  "ikev2TransformTypes":{"encr":[{"name":"ENCR_AES_GCM_16","keyLength":256,"algorithm":"aes"}],"ke":[{"group":36}],"esn":true}}}}]}""";
        String xml = """
                <bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1"><components><component type="cryptographic-asset" bom-ref="tls">
                <name>TLS</name><cryptoProperties><assetType>protocol</assetType><protocolProperties><type>tls</type><version>1.3</version>
                <cipherSuites><cipherSuite><name>TLS_AES_128_GCM_SHA256</name><tlsGroups><group>X25519MLKEM768</group><group>x25519</group></tlsGroups>
                <tlsSignatureSchemes><signatureScheme>mldsa65</signatureScheme></tlsSignatureSchemes></cipherSuite></cipherSuites>
                <ikev2TransformTypes><encr><name>ENCR_AES_GCM_16</name><keyLength>256</keyLength><algorithm>aes</algorithm></encr>
                <ke><group>36</group></ke><esn>true</esn></ikev2TransformTypes></protocolProperties></cryptoProperties></component></components></bom>""";
        for (String document : List.of(json, xml)) {
            var parsed = new CbomComponentParser(MAPPER).parse(document.getBytes(StandardCharsets.UTF_8)).get(0);
            assertThat(MAPPER.readTree(parsed.cipherSuitesJson())).isEqualTo(MAPPER.readTree("""
                    [{"name":"TLS_AES_128_GCM_SHA256","algorithms":[],"identifiers":[],"tlsGroups":["X25519MLKEM768","x25519"],"tlsSignatureSchemes":["mldsa65"]}]"""));
            assertThat(MAPPER.readTree(parsed.ikev2TransformTypesJson())).isEqualTo(MAPPER.readTree("""
                    {"encr":[{"name":"ENCR_AES_GCM_16","keyLength":256,"algorithm":"aes"}],"ke":[{"group":36}],"esn":true}"""));
        }
    }

    private static CbomQuantumClass classOf(List<String> groups) {
        var result = CbomQuantumClassifier.classifyOwn(tls(groups, List.of()), TABLE);
        assertThat(result.function()).isEqualTo(CbomCryptoFunctionClass.KEY_ESTABLISHMENT);
        return result.quantumClass();
    }

    private static AlgorithmReview review(String profile, CbomComponent protocol) {
        return CbomApplicationReadinessService.reviewProtocols(List.of(protocol), List.of(), AlgorithmReview.NONE, TABLE, RULES.eligibility(), profile);
    }

    private static CbomComponent tls(List<String> groups, List<String> schemes) {
        CbomComponent c = protocol("TLS");
        var suite = MAPPER.createObjectNode().put("name", "TLS_AES_256_GCM_SHA384");
        groups.forEach(suite.putArray("tlsGroups")::add);
        schemes.forEach(suite.putArray("tlsSignatureSchemes")::add);
        c.setCipherSuites(MAPPER.createArrayNode().add(suite).toString());
        return c;
    }

    private static CbomComponent ike(String transforms) {
        CbomComponent c = protocol("IKEv2");
        c.setIkev2TransformTypes(transforms);
        return c;
    }

    private static CbomComponent protocol(String name) {
        CbomComponent c = new CbomComponent();
        c.setAssetType(CbomAssetType.PROTOCOL);
        c.setName(name);
        return c;
    }
}
