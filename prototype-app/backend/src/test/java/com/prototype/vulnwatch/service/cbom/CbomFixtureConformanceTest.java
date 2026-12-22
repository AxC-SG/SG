package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Every CBOM test fixture must be CycloneDX-conformant, so tests exercise only documents the product
 * accepts. A failure here means the fixture uses a non-spec field. The demo CBOM files are
 * included because the customer demo ingests them through the pipeline.
 */
class CbomFixtureConformanceTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @ParameterizedTest
    @ValueSource(strings = {
            "cbom/valid.cdx.json",
            "cbom/contradictory.cdx.json",
            "cbom/incomplete.cdx.json",
            "cbom/superseded-v1.cdx.json",
            "cbom/superseded-v2.cdx.json",
            "fixtures/bom/cbom-9-assets.cdx.json",
            "demo-data/checkout-crypto.cbom.json",
            "demo-data/partner-gateway.cbom.json"
    })
    void fixtureIsSpecConformant(String resource) throws Exception {
        byte[] content = read(resource);
        CbomSchemaValidator.Result result = CbomSchemaValidator.validate(mapper.readTree(content));
        assertThat(result.issues()).as("schema issues in %s", resource).isEmpty();
        assertThat(new CbomComponentParser(mapper).parse(content)).as("components in %s", resource).isNotEmpty();
    }

    @Test
    void invalidFixtureIsRejectedByTheValidator() throws IOException {
        CbomSchemaValidator.Result result = CbomSchemaValidator.validate(mapper.readTree(read("cbom/invalid.cdx.json")));
        assertThat(result.valid()).isFalse();
    }

    private static byte[] read(String resource) throws IOException {
        try (InputStream in = CbomFixtureConformanceTest.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IOException("Missing fixture " + resource);
            }
            return in.readAllBytes();
        }
    }
}
