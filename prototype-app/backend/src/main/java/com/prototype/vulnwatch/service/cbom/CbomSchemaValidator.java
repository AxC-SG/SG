package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.networknt.schema.Error;
import com.networknt.schema.InputFormat;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import com.networknt.schema.resource.InputStreamSource;
import com.networknt.schema.resource.ResourceLoader;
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

    private static final SchemaRegistry REGISTRY = SchemaRegistry.withDefaultDialect(
            SpecificationVersion.DRAFT_7,
            builder -> builder.schemaLoader(loader -> loader.resourceLoaders(loaders -> loaders.add(new BundledSchemaLoader()))));
    private static final Map<String, Schema> SCHEMAS = Map.of(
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
        Schema schema = specVersion == null ? null : SCHEMAS.get(specVersion);
        if (schema == null) {
            return new Result(specVersion, List.of(new Issue("/specVersion",
                    "Unsupported CycloneDX specVersion " + specVersion + "; supported: " + SUPPORTED_SPEC_VERSIONS)));
        }
        List<Issue> issues = new ArrayList<>();
        // The validator reads Jackson 3 trees and the application uses Jackson 2, so the document is passed as text.
        for (Error message : schema.validate(document.toString(), InputFormat.JSON)) {
            String pointer = message.getInstanceLocation().toString();
            issues.add(new Issue(pointer.isEmpty() ? "/" : pointer, message.getMessage()));
        }
        issues.sort(Comparator.comparing(Issue::path).thenComparing(Issue::message));
        return new Result(specVersion, List.copyOf(issues));
    }

    private static Schema load(String specVersion) {
        String resource = SCHEMA_RESOURCES.get(specVersion);
        try (InputStream in = CbomSchemaValidator.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("Missing bundled CycloneDX schema " + resource);
            }
            String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return REGISTRY.getSchema(content, InputFormat.JSON);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read bundled CycloneDX schema " + resource, e);
        }
    }

    /** Resolves a schema reference by file name to the bundled copy; anything else is refused. */
    private static final class BundledSchemaLoader implements ResourceLoader {
        @Override
        public InputStreamSource getResource(com.networknt.schema.AbsoluteIri iri) {
            String text = iri.toString();
            String name = text.substring(text.lastIndexOf('/') + 1);
            if (!BUNDLED_FILES.contains(name)) {
                return null;
            }
            return () -> CbomSchemaValidator.class.getClassLoader().getResourceAsStream("cyclonedx/" + name);
        }
    }
}
