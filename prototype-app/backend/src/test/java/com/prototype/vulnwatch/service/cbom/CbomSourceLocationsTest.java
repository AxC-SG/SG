package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class CbomSourceLocationsTest {
    private final ObjectMapper json = new ObjectMapper();
    @Test
    void parsesOptionalSonarOccurrencesWithoutCombiningDistinctLines() throws Exception {
        String document = """
                {"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[
                  {"type":"cryptographic-asset","bom-ref":"a","name":"SHA-256",
                   "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash"}},
                   "evidence":{"occurrences":[{"location":"src/Crypto.java","line":7,"offset":0,"additionalContext":"digest call"},
                     {"location":"src/Crypto.java","line":12},{"location":"src/Crypto.java","line":7,"offset":0,"additionalContext":"digest call"},
                     {"location":"src/Other.java"}]}},
                  {"type":"cryptographic-asset","name":"SHA-384","cryptoProperties":{"assetType":"algorithm"}}]}
                """;
        var rows = new CbomComponentParser(json).parse(document.getBytes(StandardCharsets.UTF_8));
        var locations = json.readTree(rows.get(0).sourceLocations());
        assertThat(locations.size()).isEqualTo(3);
        assertThat(locations.get(0).path("line").asInt()).isEqualTo(7);
        assertThat(locations.get(0).path("offset").asInt()).isZero();
        assertThat(locations.get(1).path("line").asInt()).isEqualTo(12);
        assertThat(locations.get(2).has("line")).isFalse();
        assertThat(json.readTree(rows.get(1).sourceLocations()).isEmpty()).isTrue();
    }
    @Test
    void xmlOccurrencesAndLineRangesRemainOptionalDeclaredEvidence() throws Exception {
        var component = json.readTree("""
                {"evidence":{"occurrences":{"occurrence":{"location":"src/Crypto.java","lineRange":{"start":"3","end":"5"}}}}}
                """);
        var row = CbomSourceLocations.read(CbomSourceLocations.extract(component)).get(0);
        assertThat(row.path("line").asInt()).isEqualTo(3);
        assertThat(row.path("endLine").asInt()).isEqualTo(5);
        assertThat(row.has("offset")).isFalse();
    }
    @Test
    void findingEvidenceKeepsExistingFieldsAndDoesNotInventMissingLocations() throws Exception {
        String original = "{\"rule\":\"test-rule\",\"detail\":\"original evidence\"}";
        assertThat(CbomSourceLocations.appendEvidence(original, "[]")).isEqualTo(original);
        var value = json.readTree(CbomSourceLocations.appendEvidence(original, "[{\"location\":\"src/A.java\",\"line\":9}]"));
        assertThat(value.path("detail").asText()).isEqualTo("original evidence");
        assertThat(value.path("sourceLocations").get(0).path("line").asInt()).isEqualTo(9);
    }
}
