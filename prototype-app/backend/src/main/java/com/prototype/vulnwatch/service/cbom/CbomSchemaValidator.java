package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.networknt.schema.InputFormat;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersion;
import com.networknt.schema.ValidationMessage;
import com.networknt.schema.resource.InputStreamSource;
import com.networknt.schema.resource.SchemaLoader;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Validates CycloneDX JSON CBOM documents against the bundled 1.6 and 1.7 schemas.
 *
 * <p>Only the schemas on the classpath under {@code cyclonedx/} are used. External references
 * ({@code spdx.schema.json}, {@code jsf-0.82.schema.json}, {@code cryptography-defs.schema.json})
 * resolve to the same bundled copies, so validation never reaches the network.
 */
public final class CbomSchemaValidator {

    public static final List<String> SUPPORTED_SPEC_VERSIONS = List.of("1.6", "1.7");
    private static final Map<String, String> SCHEMA_RESOURCES = Map.of(
            "1.6", "cyclonedx/bom-1.6.schema.json",
            "1.7", "cyclonedx/bom-1.7.schema.json");
    private static final Set<String> BUNDLED_FILES = Set.of(
            "bom-1.6.schema.json", "bom-1.7.schema.json", "spdx.schema.json",
            "jsf-0.82.schema.json", "cryptography-defs.schema.json");

    /** One problem found in a document. {@code path} is a JSON pointer into the document. */
    public record Issue(String path, String message) { }

    /** The outcome for one document. Empty issues mean the document is valid. */
    public record Result(String specVersion, List<Issue> issues) {
        public boolean valid() {
            return issues.isEmpty();
        }
    }

    private static final JsonSchemaFactory FACTORY = JsonSchemaFactory.getInstance(
            SpecVersion.VersionFlag.V7,
            builder -> builder.schemaLoaders(loaders -> loaders.add(new BundledSchemaLoader())));
    private static final Map<String, JsonSchema> SCHEMAS = Map.of(
            "1.6", load("1.6"),
            "1.7", load("1.7"));

    private CbomSchemaValidator() {
    }

    /** Validates a parsed JSON document. Unsupported or missing specVersion is reported as an issue. */
    public static Result validate(JsonNode document) {
        JsonNode bomFormat = document.path("bomFormat");
        if (!"CycloneDX".equals(bomFormat.asText(null))) {
            return new Result(null, List.of(new Issue("/bomFormat", "bomFormat must be CycloneDX")));
        }
        String specVersion = document.path("specVersion").asText(null);
        JsonSchema schema = specVersion == null ? null : SCHEMAS.get(specVersion);
        if (schema == null) {
            return new Result(specVersion, List.of(new Issue("/specVersion",
                    "Unsupported CycloneDX specVersion " + specVersion + "; supported: " + SUPPORTED_SPEC_VERSIONS)));
        }
        List<Issue> issues = new ArrayList<>();
        for (ValidationMessage message : schema.validate(document)) {
            issues.add(new Issue(pointer(message.getInstanceLocation().toString()), message.getMessage()));
        }
        issues.sort(Comparator.comparing(Issue::path).thenComparing(Issue::message));
        return new Result(specVersion, List.copyOf(issues));
    }

    /** Converts a networknt location such as {@code $.components[0].name} to a JSON pointer. */
    static String pointer(String location) {
        String path = location.startsWith("$") ? location.substring(1) : location;
        String pointer = path.replace("[", "/").replace("]", "").replace(".", "/");
        return pointer.isEmpty() ? "/" : pointer;
    }

    private static JsonSchema load(String specVersion) {
        String resource = SCHEMA_RESOURCES.get(specVersion);
        try (InputStream in = CbomSchemaValidator.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("Missing bundled CycloneDX schema " + resource);
            }
            String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return FACTORY.getSchema(content, InputFormat.JSON);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read bundled CycloneDX schema " + resource, e);
        }
    }

    /** Resolves a schema reference by file name to the bundled copy; anything else is refused. */
    private static final class BundledSchemaLoader implements SchemaLoader {
        @Override
        public InputStreamSource getSchema(com.networknt.schema.AbsoluteIri iri) {
            String text = iri.toString();
            String name = text.substring(text.lastIndexOf('/') + 1);
            if (!BUNDLED_FILES.contains(name)) {
                return null;
            }
            return () -> CbomSchemaValidator.class.getClassLoader().getResourceAsStream("cyclonedx/" + name);
        }
    }
}
