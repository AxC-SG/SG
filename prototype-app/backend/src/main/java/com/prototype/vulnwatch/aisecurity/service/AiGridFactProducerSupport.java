package com.prototype.vulnwatch.aisecurity.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

final class AiGridFactProducerSupport {
    private AiGridFactProducerSupport() {}

    static void copy(AiGridFactProducer.FactInput input, String attribute, String factKey,
                     List<AiGridFactProducer.ProducedFact> output) {
        JsonNode value = input.attributes().get(attribute);
        if (value != null && !value.isNull()) output.add(known(factKey, value, attribute));
    }

    /** Copies a word the provider chose. A blank or "UNKNOWN" word is no answer. */
    static void copyWord(AiGridFactProducer.FactInput input, String attribute, String factKey,
                         List<AiGridFactProducer.ProducedFact> output) {
        JsonNode value = input.attributes().get(attribute);
        if (value == null || value.isNull()) return;
        String word = value.asText("").trim();
        if (word.isEmpty() || "UNKNOWN".equalsIgnoreCase(word)) output.add(unknown(factKey, attribute));
        else output.add(known(factKey, value, attribute));
    }

    /** Copies a status in capital letters, because providers write the same status as "Failed" or "FAILED". */
    static void copyStatus(AiGridFactProducer.FactInput input, String attribute, String factKey,
                           List<AiGridFactProducer.ProducedFact> output) {
        JsonNode value = input.attributes().get(attribute);
        if (value == null || value.isNull()) return;
        String status = value.asText("").trim().toUpperCase(Locale.ROOT);
        if (status.isEmpty() || "UNKNOWN".equals(status)) output.add(unknown(factKey, attribute));
        else output.add(known(factKey, JsonNodeFactory.instance.textNode(status), attribute));
    }

    static AiGridFactProducer.ProducedFact known(String factKey, JsonNode value, String attribute) {
        return new AiGridFactProducer.ProducedFact(factKey, value, "KNOWN", "PROVIDER_OBSERVED",
                "CONFIGURATION", attribute, 1.0, "DIRECT_PROVIDER_ATTRIBUTE", "1.0.0",
                List.of("attributes." + attribute), "1.0.0");
    }

    static AiGridFactProducer.ProducedFact unknown(String factKey, String attribute) {
        return new AiGridFactProducer.ProducedFact(factKey, null, "UNKNOWN", "PROVIDER_OBSERVED",
                "CONFIGURATION", attribute, null, "DIRECT_PROVIDER_ATTRIBUTE", "1.0.0",
                List.of("attributes." + attribute), "1.0.0");
    }

    static AiGridFactProducer.ProducedFact unknown(String factKey, JsonNode value, String attribute) {
        return new AiGridFactProducer.ProducedFact(factKey, value, "UNKNOWN", "PROVIDER_OBSERVED",
                "CONFIGURATION", attribute, null, "DIRECT_PROVIDER_ATTRIBUTE", "1.0.0",
                List.of("attributes." + attribute), "1.0.0");
    }

    static List<AiGridFactProducer.ProducedFact> facts() { return new ArrayList<>(); }

    static JsonNode value(ObjectMapper mapper, Object value) { return mapper.valueToTree(value); }
}
