package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

class CbomSchemaValidatorTest {

    private final ObjectMapper mapper = new ObjectMapper();

    private CbomSchemaValidator.Result validate(String json) throws Exception {
        return CbomSchemaValidator.validate(mapper.readTree(json));
    }

    @Test
    void acceptsAConformantSpec16Document() throws Exception {
        CbomSchemaValidator.Result result = validate(CbomComponentParserTest.SPEC_16_JSON);

        assertThat(result.valid()).isTrue();
        assertThat(result.specVersion()).isEqualTo("1.6");
    }

    @Test
    void acceptsASpec17DocumentWithItsOwnSchema() throws Exception {
        String spec17 = """
                {"bomFormat":"CycloneDX","specVersion":"1.7","components":[
                  {"type":"cryptographic-asset","bom-ref":"alg:aes","name":"AES-128",
                   "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae"}}}]}
                """;

        assertThat(validate(spec17).valid()).isTrue();
    }

    @Test
    void reportsAnUnsupportedSpecVersion() throws Exception {
        CbomSchemaValidator.Result result = validate("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.4\",\"components\":[]}");

        assertThat(result.valid()).isFalse();
        assertThat(result.issues()).singleElement()
                .satisfies(issue -> assertThat(issue.path()).isEqualTo("/specVersion"));
    }

    @Test
    void reportsANonCycloneDxDocument() throws Exception {
        CbomSchemaValidator.Result result = validate("{\"spdxVersion\":\"SPDX-2.3\",\"specVersion\":\"1.6\"}");

        assertThat(result.issues()).singleElement()
                .satisfies(issue -> assertThat(issue.path()).isEqualTo("/bomFormat"));
    }

    @Test
    void reportsSchemaViolationsWithPointers() throws Exception {
        String nonSpec = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{\"type\":\"cryptographic-asset\","
                + "\"name\":\"x\",\"cryptoProperties\":{\"assetType\":\"algorithm\","
                + "\"algorithmProperties\":{\"primitive\":\"RSA\"}}}]}";

        CbomSchemaValidator.Result result = validate(nonSpec);

        assertThat(result.valid()).isFalse();
        assertThat(result.issues()).anySatisfy(issue -> assertThat(issue.path()).contains("/components/0/cryptoProperties"));
    }

    @Test
    void namesTheExactFieldOnceAndTheDocumentRootAsASlash() throws Exception {
        CbomSchemaValidator.Result result = validate("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"unknownField\":1,"
                + "\"components\":[{\"type\":\"library\",\"name\":7}]}");

        assertThat(result.issues()).extracting(CbomSchemaValidator.Issue::path).containsExactly("/", "/components/0/name");
        assertThat(result.issues()).extracting(CbomSchemaValidator.Issue::message)
                .allSatisfy(message -> assertThat(message).doesNotContain("$.", "/components"));
    }
}
