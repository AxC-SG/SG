package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.util.BomInputLimits;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Parses a CycloneDX CBOM into cryptographic components, spec field names only.
 *
 * <p>JSON documents are schema-validated against the bundled CycloneDX 1.6 or 1.7 schema before
 * parsing; an invalid document is rejected with a {@link CbomValidationException}. XML has no bundled
 * schema, so XML is checked for a supported specVersion and parsed structurally.
 */
@Service
public class CbomComponentParser {

    private final ObjectMapper objectMapper;
    private final CbomStreamingParser streaming;

    public CbomComponentParser(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        this.streaming = new CbomStreamingParser(objectMapper);
    }

    public List<CbomParsedComponent> parse(byte[] content) throws IOException {
        BomInputLimits.checkBytes(content);
        boolean xml = looksLikeXml(content);
        if (!xml) {
            validateJson(content);
        }
        CbomStreamingParser.ParsedDocument document = streaming.read(content);
        if (xml && !CbomSchemaValidator.SUPPORTED_SPEC_VERSIONS.contains(document.specVersion())) {
            throw new CbomValidationException(List.of(new CbomSchemaValidator.Issue("/specVersion",
                    "Unsupported CycloneDX specVersion " + document.specVersion()
                            + "; supported: " + CbomSchemaValidator.SUPPORTED_SPEC_VERSIONS)));
        }
        return document.components();
    }

    private void validateJson(byte[] content) throws IOException {
        JsonNode root = objectMapper.readTree(content);
        if (root == null || !root.isObject()) {
            throw new IOException("BOM must be a JSON object");
        }
        CbomSchemaValidator.Result result = CbomSchemaValidator.validate(root);
        if (!result.valid()) {
            throw new CbomValidationException(result.issues());
        }
    }

    private static boolean looksLikeXml(byte[] content) {
        String prefix = new String(content, 0, Math.min(content.length, 100), StandardCharsets.UTF_8).trim();
        return prefix.startsWith("<");
    }
}
