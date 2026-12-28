package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomAssetType;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class CbomComponentParserTest {

    private final CbomComponentParser parser = new CbomComponentParser(new ObjectMapper());

    /** A CycloneDX 1.6 CBOM that uses only spec field names, with every asset kind and a library. */
    static final String SPEC_16_JSON = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "version": 1,
              "components": [
                {
                  "type": "cryptographic-asset",
                  "bom-ref": "alg:rsa",
                  "name": "RSA-2048",
                  "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                      "primitive": "pke",
                      "parameterSetIdentifier": "2048",
                      "cryptoFunctions": ["keygen", "encrypt"],
                      "classicalSecurityLevel": 112,
                      "nistQuantumSecurityLevel": 0
                    }
                  }
                },
                {
                  "type": "cryptographic-asset",
                  "bom-ref": "key:rsa",
                  "name": "Signing key",
                  "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                      "type": "private-key",
                      "state": "active",
                      "size": 2048,
                      "format": "pkcs8",
                      "algorithmRef": "alg:rsa"
                    }
                  },
                  "properties": [
                    {"name": "cdx:cbom:storageLocation", "value": "managed-hsm"},
                    {"name": "cdx:cbom:usedIn", "value": "release signing"}
                  ]
                },
                {
                  "type": "cryptographic-asset",
                  "bom-ref": "alg:sha256rsa",
                  "name": "SHA256withRSA",
                  "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "signature", "parameterSetIdentifier": "2048"}
                  }
                },
                {
                  "type": "cryptographic-asset",
                  "bom-ref": "cert:api",
                  "name": "api.example.com",
                  "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                      "subjectName": "CN=api.example.com",
                      "issuerName": "CN=Example CA",
                      "notValidBefore": "2025-07-01T00:00:00Z",
                      "notValidAfter": "2026-07-01T00:00:00Z",
                      "signatureAlgorithmRef": "alg:sha256rsa",
                      "certificateFormat": "X.509"
                    }
                  }
                },
                {
                  "type": "cryptographic-asset",
                  "bom-ref": "alg:aes",
                  "name": "AES-128-GCM",
                  "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                      "primitive": "ae",
                      "parameterSetIdentifier": "128",
                      "mode": "gcm",
                      "cryptoFunctions": ["encrypt", "decrypt"],
                      "classicalSecurityLevel": 128
                    }
                  }
                },
                {
                  "type": "cryptographic-asset",
                  "bom-ref": "proto:tls",
                  "name": "TLS 1.3",
                  "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                      "type": "tls",
                      "version": "1.3",
                      "cipherSuites": [
                        {"name": "TLS_AES_128_GCM_SHA256", "algorithms": ["alg:aes"], "identifiers": ["0x1301"]}
                      ],
                      "cryptoRefArray": ["alg:rsa"]
                    }
                  }
                },
                {
                  "type": "library",
                  "bom-ref": "lib:openssl",
                  "name": "OpenSSL",
                  "version": "3.0.13",
                  "purl": "pkg:generic/openssl@3.0.13"
                },
                {
                  "type": "library",
                  "bom-ref": "lib:unused",
                  "name": "Ordinary library",
                  "version": "1.0.0"
                }
              ],
              "dependencies": [
                {"ref": "lib:openssl", "provides": ["alg:aes"]},
                {"ref": "lib:unused"}
              ]
            }
            """;

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static CbomParsedComponent byRef(List<CbomParsedComponent> components, String bomRef) {
        return components.stream().filter(c -> bomRef.equals(c.bomRef())).findFirst().orElseThrow();
    }

    @Test
    void explicitlyDeclaredCryptoLibraryIsRetainedWithoutInventingAnAlgorithmProvider() throws Exception {
        String document = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
                  {"type":"library","bom-ref":"lib:declared","name":"pgcrypto",
                   "properties":[{"name":"scoutgrid:cbom:crypto-library","value":"true"}]},
                  {"type":"library","bom-ref":"lib:ordinary","name":"ordinary dependency"},
                  {"type":"library","bom-ref":"lib:false","name":"unconfirmed",
                   "properties":[{"name":"scoutgrid:cbom:crypto-library","value":"false"}]}]}
                """;
        var components = parser.parse(document.getBytes(StandardCharsets.UTF_8));
        assertThat(components).hasSize(1);
        assertThat(components.get(0).assetType()).isEqualTo(CbomAssetType.LIBRARY);
        assertThat(components.get(0).bomRef()).isEqualTo("lib:declared");
        assertThat(components.get(0).algorithmRefBomRef()).isNull();
    }

    @Test
    void aLibraryWithACryptographicPackageNameIsRetainedWithoutTheScoutGridMarker() throws Exception {
        String document = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
                  {"type":"library","bom-ref":"lib:pyca","name":"cryptography","version":"51.0.0",
                   "purl":"pkg:pypi/cryptography@51.0.0"},
                  {"type":"library","bom-ref":"lib:cffi","name":"cffi","version":"2.1.1","purl":"pkg:pypi/cffi@2.1.1"}]}
                """;
        var components = parser.parse(document.getBytes(StandardCharsets.UTF_8));
        assertThat(components).extracting(CbomParsedComponent::bomRef).containsExactly("lib:pyca");
        assertThat(components.get(0).assetType()).isEqualTo(CbomAssetType.LIBRARY);
    }

    @Test
    void parsesEachAssetKindFromSpecFieldNames() throws Exception {
        List<CbomParsedComponent> components = parser.parse(bytes(SPEC_16_JSON));

        CbomParsedComponent rsa = byRef(components, "alg:rsa");
        assertThat(rsa.assetType()).isEqualTo(CbomAssetType.ALGORITHM);
        assertThat(rsa.primitive()).isEqualTo("pke");
        assertThat(rsa.parameterSetIdentifier()).isEqualTo("2048");
        assertThat(rsa.oid()).isEqualTo("1.2.840.113549.1.1.1");
        assertThat(rsa.cryptoFunctions()).containsExactly("keygen", "encrypt");
        assertThat(rsa.classicalSecurityLevel()).isEqualTo(112);
        assertThat(rsa.nistQuantumSecurityLevel()).isZero();

        CbomParsedComponent aes = byRef(components, "alg:aes");
        assertThat(aes.mode()).isEqualTo("gcm");
        assertThat(aes.cryptoFunctions()).containsExactly("encrypt", "decrypt");

        CbomParsedComponent key = byRef(components, "key:rsa");
        assertThat(key.assetType()).isEqualTo(CbomAssetType.RELATED_CRYPTO_MATERIAL);
        assertThat(key.componentType()).isEqualTo("private-key");
        assertThat(key.state()).isEqualTo("active");
        assertThat(key.keySize()).isEqualTo(2048);
        assertThat(key.format()).isEqualTo("pkcs8");
        assertThat(key.algorithmRefBomRef()).isEqualTo("alg:rsa");
        assertThat(key.storageLocation()).isEqualTo("managed-hsm");
        assertThat(key.usedIn()).isEqualTo("release signing");

        CbomParsedComponent cert = byRef(components, "cert:api");
        assertThat(cert.assetType()).isEqualTo(CbomAssetType.CERTIFICATE);
        assertThat(cert.notBefore()).isEqualTo(LocalDate.parse("2025-07-01"));
        assertThat(cert.notAfter()).isEqualTo(LocalDate.parse("2026-07-01"));
        assertThat(cert.issuer()).isEqualTo("CN=Example CA");
        assertThat(cert.subject()).isEqualTo("CN=api.example.com");
        assertThat(cert.certificateFormat()).isEqualTo("X.509");
        assertThat(cert.algorithmRefBomRef()).isEqualTo("alg:sha256rsa");

        CbomParsedComponent tls = byRef(components, "proto:tls");
        assertThat(tls.assetType()).isEqualTo(CbomAssetType.PROTOCOL);
        assertThat(tls.protocolVersion()).isEqualTo("1.3");
        assertThat(tls.cipherSuitesJson()).contains("TLS_AES_128_GCM_SHA256").contains("0x1301");
    }

    @Test
    void keepsOnlyLibrariesThatProvideAssets() throws Exception {
        List<CbomParsedComponent> components = parser.parse(bytes(SPEC_16_JSON));

        CbomParsedComponent openssl = byRef(components, "lib:openssl");
        assertThat(openssl.assetType()).isEqualTo(CbomAssetType.LIBRARY);
        assertThat(openssl.libraryPurl()).isEqualTo("pkg:generic/openssl@3.0.13");
        assertThat(openssl.libraryVersion()).isEqualTo("3.0.13");
        assertThat(components.stream().map(CbomParsedComponent::bomRef)).doesNotContain("lib:unused");
    }

    @Test
    void readsDependenciesThatAppearAfterTheComponents() throws Exception {
        // The dependency graph is read in a first pass, so provider detection does not depend on order.
        String reordered = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":["
                + "{\"type\":\"library\",\"bom-ref\":\"lib:openssl\",\"name\":\"OpenSSL\",\"version\":\"3.0.13\"},"
                + "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"alg:aes\",\"name\":\"AES\",\"cryptoProperties\":"
                + "{\"assetType\":\"algorithm\",\"algorithmProperties\":{\"primitive\":\"ae\"}}}],"
                + "\"dependencies\":[{\"ref\":\"lib:openssl\",\"provides\":[\"alg:aes\"]}]}";
        assertThat(parser.parse(bytes(reordered))).extracting(CbomParsedComponent::bomRef)
                .containsExactlyInAnyOrder("lib:openssl", "alg:aes");
    }

    @Test
    void rejectsNonSpecFieldsWithValidationIssues() {
        String nonSpec = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "components": [
                    {
                      "type": "cryptographic-asset",
                      "bom-ref": "crypto:rsa",
                      "name": "RSA signing key",
                      "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {"primitive": "RSA", "keySize": 1024}
                      }
                    }
                  ]
                }
                """;

        assertThatThrownBy(() -> parser.parse(bytes(nonSpec)))
                .isInstanceOfSatisfying(CbomValidationException.class, e -> {
                    assertThat(e.issues()).isNotEmpty();
                    assertThat(e.issues().toString()).contains("keySize");
                });
    }

    @Test
    void rejectsAnUnknownAssetTypeInsteadOfFallingBackToUnknown() {
        String unknown = SPEC_16_JSON.replace("\"assetType\": \"protocol\"", "\"assetType\": \"token\"");

        assertThatThrownBy(() -> parser.parse(bytes(unknown)))
                .isInstanceOf(CbomValidationException.class);
    }

    @Test
    void rejectsUnsupportedSpecVersionsAndMissingVersions() {
        String v15 = SPEC_16_JSON.replace("\"specVersion\": \"1.6\"", "\"specVersion\": \"1.5\"");
        String missing = SPEC_16_JSON.replace("\"specVersion\": \"1.6\",", "");

        assertThatThrownBy(() -> parser.parse(bytes(v15)))
                .isInstanceOfSatisfying(CbomValidationException.class, e -> assertThat(e.issues().get(0).path()).isEqualTo("/specVersion"));
        assertThatThrownBy(() -> parser.parse(bytes(missing)))
                .isInstanceOf(CbomValidationException.class);
    }

    @Test
    void parsesSpec16XmlWithPropertiesAndRefs() throws Exception {
        String xml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
                  <components>
                    <component type="cryptographic-asset" bom-ref="alg:aes">
                      <name>AES-128-GCM</name>
                      <cryptoProperties>
                        <assetType>algorithm</assetType>
                        <algorithmProperties>
                          <primitive>ae</primitive>
                          <parameterSetIdentifier>128</parameterSetIdentifier>
                          <mode>gcm</mode>
                          <cryptoFunctions><cryptoFunction>encrypt</cryptoFunction><cryptoFunction>decrypt</cryptoFunction></cryptoFunctions>
                          <classicalSecurityLevel>128</classicalSecurityLevel>
                        </algorithmProperties>
                      </cryptoProperties>
                      <properties>
                        <property name="cdx:cbom:usedIn">transport</property>
                      </properties>
                    </component>
                    <component type="cryptographic-asset" bom-ref="key:aes">
                      <name>AES key</name>
                      <cryptoProperties>
                        <assetType>related-crypto-material</assetType>
                        <relatedCryptoMaterialProperties>
                          <type>secret-key</type>
                          <size>128</size>
                          <algorithmRef>alg:aes</algorithmRef>
                        </relatedCryptoMaterialProperties>
                      </cryptoProperties>
                    </component>
                  </components>
                </bom>
                """;

        List<CbomParsedComponent> components = parser.parse(bytes(xml));

        CbomParsedComponent aes = byRef(components, "alg:aes");
        assertThat(aes.primitive()).isEqualTo("ae");
        assertThat(aes.mode()).isEqualTo("gcm");
        assertThat(aes.cryptoFunctions()).containsExactly("encrypt", "decrypt");
        assertThat(aes.classicalSecurityLevel()).isEqualTo(128);
        assertThat(aes.usedIn()).isEqualTo("transport");
        CbomParsedComponent key = byRef(components, "key:aes");
        assertThat(key.keySize()).isEqualTo(128);
        assertThat(key.algorithmRefBomRef()).isEqualTo("alg:aes");
    }

    @Test
    void parsesSpec17XmlAlgorithmFamily() throws Exception {
        String xml = """
                <bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
                  <components>
                    <component type="cryptographic-asset" bom-ref="alg:ecdh">
                      <name>ECDH P-256</name>
                      <cryptoProperties>
                        <assetType>algorithm</assetType>
                        <algorithmProperties>
                          <primitive>key-agree</primitive>
                          <algorithmFamily>ECDH</algorithmFamily>
                          <ellipticCurve>secp256r1</ellipticCurve>
                        </algorithmProperties>
                      </cryptoProperties>
                    </component>
                  </components>
                </bom>
                """;

        CbomParsedComponent ecdh = parser.parse(bytes(xml)).get(0);
        assertThat(ecdh.algorithmFamily()).isEqualTo("ECDH");
        assertThat(ecdh.curve()).isEqualTo("secp256r1");
    }

    @Test
    void rejectsXmlWithUnsupportedNamespaceVersion() {
        String xml = "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.4\"><components/></bom>";

        assertThatThrownBy(() -> parser.parse(bytes(xml)))
                .isInstanceOf(CbomValidationException.class);
    }

    @Test
    void fingerprintsAreStableForTheSameBomRef() throws Exception {
        Map<String, String> first = parser.parse(bytes(SPEC_16_JSON)).stream()
                .collect(java.util.stream.Collectors.toMap(CbomParsedComponent::bomRef, CbomParsedComponent::componentFingerprint));
        Map<String, String> second = parser.parse(bytes(SPEC_16_JSON)).stream()
                .collect(java.util.stream.Collectors.toMap(CbomParsedComponent::bomRef, CbomParsedComponent::componentFingerprint));
        assertThat(second).isEqualTo(first);
    }

    /** Components as the application's own CBOM declares them: a hash, an AEAD cipher, key material and a protocol. */
    @Test
    void mapsEveryDeclaredPropertyOfAlgorithmMaterialAndProtocol() throws Exception {
        String json = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
                 {"type":"cryptographic-asset","bom-ref":"crypto/algorithm/aes-256-gcm","name":"AES-256-GCM",
                  "cryptoProperties":{"assetType":"algorithm","oid":"2.16.840.1.101.3.4.1.46","algorithmProperties":{
                   "primitive":"ae","parameterSetIdentifier":"256","executionEnvironment":"software-plain-ram",
                   "implementationPlatform":"generic","certificationLevel":["unknown"],"mode":"gcm",
                   "cryptoFunctions":["encrypt","decrypt","tag","verify"],"classicalSecurityLevel":256}}},
                 {"type":"cryptographic-asset","bom-ref":"crypto/material/key","name":"Active key slot",
                  "cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{
                   "type":"secret-key","id":"APP_CREDENTIAL_ENCRYPTION_KEY_ID","algorithmRef":"crypto/algorithm/aes-256-gcm",
                   "size":256,"format":"base64","securedBy":{"mechanism":"Deployment secret injection"}}}},
                 {"type":"cryptographic-asset","bom-ref":"crypto/protocol/tls","name":"Outbound TLS",
                  "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3"}}}
                ]}
                """;
        Map<String, CbomParsedComponent> byRef = parser.parse(bytes(json)).stream()
                .collect(java.util.stream.Collectors.toMap(CbomParsedComponent::bomRef, c -> c));

        CbomParsedComponent aes = byRef.get("crypto/algorithm/aes-256-gcm");
        assertThat(aes.primitive()).isEqualTo("ae");
        assertThat(aes.parameterSetIdentifier()).isEqualTo("256");
        assertThat(aes.mode()).isEqualTo("gcm");
        assertThat(aes.oid()).isEqualTo("2.16.840.1.101.3.4.1.46");
        assertThat(aes.cryptoFunctions()).containsExactly("encrypt", "decrypt", "tag", "verify");
        assertThat(aes.classicalSecurityLevel()).isEqualTo(256);
        assertThat(aes.executionEnvironment()).isEqualTo("software-plain-ram");
        assertThat(aes.implementationPlatform()).isEqualTo("generic");
        assertThat(aes.certificationLevels()).containsExactly("unknown");

        CbomParsedComponent key = byRef.get("crypto/material/key");
        assertThat(key.componentType()).isEqualTo("secret-key");
        assertThat(key.materialId()).isEqualTo("APP_CREDENTIAL_ENCRYPTION_KEY_ID");
        assertThat(key.keySize()).isEqualTo(256);
        assertThat(key.format()).isEqualTo("base64");
        assertThat(key.storageLocation()).isEqualTo("Deployment secret injection");
        assertThat(key.algorithmRefBomRef()).isEqualTo("crypto/algorithm/aes-256-gcm");

        CbomParsedComponent tls = byRef.get("crypto/protocol/tls");
        assertThat(tls.componentType()).isEqualTo("tls");
        assertThat(tls.protocolVersion()).isEqualTo("1.3");
    }
}
