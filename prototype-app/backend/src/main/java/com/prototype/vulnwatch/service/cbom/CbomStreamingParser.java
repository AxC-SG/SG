package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.util.BomInputLimits;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

/**
 * Reads a CycloneDX CBOM one component at a time.
 *
 * <p>Two passes over the bytes: the first collects the dependency graph (small), the second maps
 * each component to a {@link CbomParsedComponent}. Only one component is held as a tree at a time,
 * so memory grows with the number of components rather than with document size. JSON uses Jackson's
 * token stream; XML uses StAX with DTDs and external entities disabled.
 *
 * <p>This class does not validate. Callers validate first (see {@link CbomSchemaValidator}).
 */
public final class CbomStreamingParser {

    private static final JsonFactory JSON = new JsonFactory();

    /** One dependency-graph entry: {@code provides} lists the crypto assets this ref implements. */
    public record Dependency(String ref, List<String> dependsOn, List<String> provides) { }

    public record ParsedDocument(String specVersion, List<CbomParsedComponent> components, List<Dependency> dependencies) { }

    private final ObjectMapper mapper;

    public CbomStreamingParser(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    public ParsedDocument read(byte[] content) throws IOException {
        BomInputLimits.checkBytes(content);
        return looksLikeXml(content) ? readXml(content) : readJson(content);
    }

    // ---------------------------------------------------------------- JSON

    private ParsedDocument readJson(byte[] content) throws IOException {
        String specVersion = null;
        List<Dependency> dependencies = new ArrayList<>();
        try (JsonParser parser = JSON.createParser(content)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                throw new IOException("BOM must be a JSON object");
            }
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                String field = parser.currentName();
                parser.nextToken();
                if ("specVersion".equals(field)) {
                    specVersion = parser.getValueAsString();
                } else if ("dependencies".equals(field)) {
                    dependencies = dependencies(mapper.readTree(parser));
                } else {
                    parser.skipChildren();
                }
            }
        }
        Set<String> providers = providerRefs(dependencies);
        List<CbomParsedComponent> components = new ArrayList<>();
        try (JsonParser parser = JSON.createParser(content)) {
            parser.nextToken();
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                String field = parser.currentName();
                parser.nextToken();
                if (!"components".equals(field) || parser.currentToken() != JsonToken.START_ARRAY) {
                    parser.skipChildren();
                    continue;
                }
                int count = 0;
                while (parser.nextToken() == JsonToken.START_OBJECT) {
                    JsonNode component = mapper.readTree(parser);
                    BomInputLimits.checkComponentCount(++count);
                    CbomParsedComponent parsed = mapOrReject(component, providers, count - 1);
                    if (parsed != null) {
                        components.add(parsed);
                    }
                }
            }
        }
        return new ParsedDocument(specVersion, List.copyOf(components), List.copyOf(dependencies));
    }

    /**
     * JSON dependencies are an array of {ref, dependsOn[], provides[]}. XML dependencies are nested
     * {@code <dependency ref>} elements, where child dependency elements are the dependsOn edges.
     */
    private static List<Dependency> dependencies(JsonNode node) {
        List<Dependency> result = new ArrayList<>();
        for (JsonNode dependency : items(node, node.isArray() ? null : "dependency", null)) {
            String ref = text(dependency, "ref");
            if (ref == null) {
                continue;
            }
            Set<String> dependsOn = new java.util.LinkedHashSet<>(strings(dependency, "dependsOn", null));
            for (JsonNode child : items(dependency, "dependency", null)) {
                String target = text(child, "ref");
                if (target != null) {
                    dependsOn.add(target);
                }
            }
            result.add(new Dependency(ref, List.copyOf(dependsOn), strings(dependency, "provides", null)));
        }
        return result;
    }

    // ----------------------------------------------------------------- XML

    private ParsedDocument readXml(byte[] content) throws IOException {
        String specVersion = null;
        List<Dependency> dependencies = new ArrayList<>();
        try {
            XMLStreamReader reader = xmlFactory().createXMLStreamReader(new ByteArrayInputStream(content));
            specVersion = specVersionFromNamespace(reader);
            int depth = 1; // the reader is positioned on the root element
            while (reader.hasNext()) {
                int event = reader.next();
                if (event == XMLStreamConstants.START_ELEMENT) {
                    depth++;
                    if (depth == 2 && "dependencies".equals(reader.getLocalName())) {
                        dependencies = dependencies(xmlTree(reader));
                        depth--;
                    }
                } else if (event == XMLStreamConstants.END_ELEMENT) {
                    depth--;
                }
            }
            reader.close();
        } catch (XMLStreamException | IllegalArgumentException e) {
            throw new IOException("Failed to parse CycloneDX CBOM XML", e);
        }
        Set<String> providers = providerRefs(dependencies);
        List<CbomParsedComponent> components = new ArrayList<>();
        try {
            XMLStreamReader reader = xmlFactory().createXMLStreamReader(new ByteArrayInputStream(content));
            int depth = 0;
            int count = 0;
            while (reader.hasNext()) {
                int event = reader.next();
                if (event == XMLStreamConstants.START_ELEMENT) {
                    depth++;
                    if (depth == 2 && "components".equals(reader.getLocalName())) {
                        while (reader.hasNext()) {
                            int inner = reader.next();
                            if (inner == XMLStreamConstants.START_ELEMENT && "component".equals(reader.getLocalName())) {
                                BomInputLimits.checkComponentCount(++count);
                                // xmlTree leaves the reader on the component's end element.
                                CbomParsedComponent parsed = mapOrReject(xmlTree(reader), providers, count - 1);
                                if (parsed != null) {
                                    components.add(parsed);
                                }
                            } else if (inner == XMLStreamConstants.END_ELEMENT && "components".equals(reader.getLocalName())) {
                                break;
                            }
                        }
                        depth--; // the components end element was consumed above
                    }
                } else if (event == XMLStreamConstants.END_ELEMENT) {
                    depth--;
                }
            }
            reader.close();
        } catch (XMLStreamException | IllegalArgumentException e) {
            throw new IOException("Failed to parse CycloneDX CBOM XML", e);
        }
        return new ParsedDocument(specVersion, List.copyOf(components), List.copyOf(dependencies));
    }

    private static XMLInputFactory xmlFactory() {
        XMLInputFactory factory = XMLInputFactory.newFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        return factory;
    }

    private static String specVersionFromNamespace(XMLStreamReader reader) throws XMLStreamException {
        // Root is <bom xmlns="http://cyclonedx.org/schema/bom/1.6">; the namespace carries the version.
        while (reader.hasNext() && reader.next() != XMLStreamConstants.START_ELEMENT) {
            // advance to the root element
        }
        String namespace = reader.getNamespaceURI();
        if (namespace == null) {
            return null;
        }
        int slash = namespace.lastIndexOf('/');
        return slash < 0 ? null : namespace.substring(slash + 1);
    }

    /**
     * Builds a tree for the element the reader is positioned on, and leaves the reader on its end
     * element. Attributes become fields. Repeated child elements become arrays. Text-only leaves become
     * text. An element with attributes and text keeps the text under {@code value}.
     */
    private JsonNode xmlTree(XMLStreamReader reader) throws XMLStreamException {
        ObjectNode node = mapper.createObjectNode();
        for (int i = 0; i < reader.getAttributeCount(); i++) {
            node.put(reader.getAttributeLocalName(i), reader.getAttributeValue(i));
        }
        StringBuilder text = new StringBuilder();
        boolean hasChildren = false;
        while (reader.hasNext()) {
            int event = reader.next();
            if (event == XMLStreamConstants.START_ELEMENT) {
                hasChildren = true;
                String name = reader.getLocalName();
                addChild(node, name, xmlTree(reader));
            } else if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA) {
                text.append(reader.getText());
            } else if (event == XMLStreamConstants.END_ELEMENT) {
                break;
            }
        }
        String value = text.toString().trim();
        if (!hasChildren && node.isEmpty()) {
            return new TextNode(value);
        }
        if (!value.isEmpty() && !hasChildren) {
            node.put("value", value);
        }
        return node;
    }

    private void addChild(ObjectNode node, String name, JsonNode child) {
        JsonNode existing = node.get(name);
        if (existing == null) {
            node.set(name, child);
        } else if (existing instanceof ArrayNode array) {
            array.add(child);
        } else {
            ArrayNode array = mapper.createArrayNode();
            array.add(existing);
            array.add(child);
            node.set(name, array);
        }
    }

    // ------------------------------------------------------------- mapping

    private static Set<String> providerRefs(List<Dependency> dependencies) {
        Set<String> refs = new HashSet<>();
        for (Dependency dependency : dependencies) {
            if (!dependency.provides().isEmpty()) {
                refs.add(dependency.ref());
            }
        }
        return refs;
    }

    /**
     * Maps a component, turning a mapping failure (such as a missing assetType, which the schema
     * allows) into a validation issue that names the component index.
     */
    private static CbomParsedComponent mapOrReject(JsonNode component, Set<String> providers, int index) throws IOException {
        try {
            return toComponent(component, providers);
        } catch (IllegalArgumentException e) {
            throw new CbomValidationException(List.of(new CbomSchemaValidator.Issue(
                    "/components/" + index + "/cryptoProperties/assetType", e.getMessage())));
        }
    }

    /**
     * Maps one CycloneDX component to the parsed model. Returns null for components that are not
     * cryptographic assets and are not crypto libraries that provide assets.
     */
    static CbomParsedComponent toComponent(JsonNode component, Set<String> providers) {
        String type = text(component, "type");
        String bomRef = text(component, "bom-ref");
        String name = text(component, "name");
        if (name == null) {
            return null;
        }
        JsonNode crypto = component.path("cryptoProperties");
        Map<String, String> props = properties(component.path("properties"));
        // A declared crypto library can have unknown implementations. Do not invent a provides edge
        // just to retain it in the crypto inventory. Other tools do not write ScoutGrid's marker, so a library
        // whose package name is cryptographic counts too; ordinary SBOM libraries still require a provider edge.
        boolean library = "library".equals(type) && bomRef != null && (providers.contains(bomRef)
                || declaredCryptoLibrary(component.path("properties"))
                || CryptoLibraryNames.looksCryptographic(text(component, "purl"), name));
        if (!library && !"cryptographic-asset".equals(type) && crypto.isMissingNode()) {
            return null;
        }
        if (library) {
            return new CbomParsedComponent(
                    bomRef,
                    fingerprint(bomRef, name, CbomAssetType.LIBRARY, null, null, null),
                    name,
                    text(component, "description"),
                    CbomAssetType.LIBRARY,
                    /* componentType */ null,
                    /* primitive */ null,
                    /* parameterSetIdentifier */ null,
                    /* keySize */ null,
                    /* curve */ null,
                    /* mode */ null,
                    /* padding */ null,
                    /* oid */ null,
                    /* cryptoFunctions */ List.of(),
                    /* classicalSecurityLevel */ null,
                    /* nistQuantumSecurityLevel */ null,
                    /* algorithmFamily */ null,
                    /* protocolVersion */ null,
                    /* cipherSuitesJson */ null,
                    /* state */ null,
                    /* format */ null,
                    /* storageLocation */ null,
                    /* transmission */ null,
                    /* sensitivity */ null,
                    /* usedIn */ null,
                    /* notBefore */ null,
                    /* notAfter */ null,
                    /* issuer */ null,
                    /* subject */ null,
                    /* certificateFormat */ null,
                    /* algorithmRefBomRef */ null,
                    text(component, "purl"),
                    text(component, "version"),
                    null, null, List.of(), null, null, CbomSourceLocations.extract(component), null);
        }
        CbomAssetType assetType = assetType(text(crypto, "assetType"));
        JsonNode algorithm = crypto.path("algorithmProperties");
        JsonNode material = crypto.path("relatedCryptoMaterialProperties");
        JsonNode protocol = crypto.path("protocolProperties");
        JsonNode certificate = crypto.path("certificateProperties");
        String primitive = text(algorithm, "primitive");
        // Key material declares its type (private-key, secret-key...); a protocol its kind (tls, ssh, ipsec...).
        String componentType = firstNonNull(text(material, "type"), text(protocol, "type"));
        String algorithmRef = firstNonNull(text(material, "algorithmRef"), text(certificate, "signatureAlgorithmRef"));
        return new CbomParsedComponent(
                bomRef,
                fingerprint(bomRef, name, assetType, primitive, componentType, text(component, "description")),
                name,
                text(component, "description"),
                assetType,
                componentType,
                primitive,
                text(algorithm, "parameterSetIdentifier"),
                integer(material, "size"),
                firstNonNull(text(algorithm, "curve"), text(algorithm, "ellipticCurve")),
                text(algorithm, "mode"),
                text(algorithm, "padding"),
                text(crypto, "oid"),
                strings(algorithm, "cryptoFunctions", "cryptoFunction"),
                integer(algorithm, "classicalSecurityLevel"),
                integer(algorithm, "nistQuantumSecurityLevel"),
                text(algorithm, "algorithmFamily"),
                text(protocol, "version"),
                cipherSuites(protocol),
                text(material, "state"),
                text(material, "format"),
                // Custody: the mechanism the material is secured by, else a scoutgrid-style storage property.
                firstNonNull(text(material.path("securedBy"), "mechanism"), props.get("storageLocation"), props.get("storage"), props.get("location")),
                firstNonNull(props.get("transmission"), props.get("transmitted")),
                firstNonNull(props.get("sensitivity"), props.get("classification")),
                firstNonNull(props.get("usedIn"), props.get("usage"), props.get("context")),
                // Validity: a certificate's notValidBefore/After, key material's activation and expiration dates.
                parseDate(firstNonNull(text(certificate, "notValidBefore"), text(material, "activationDate"))),
                parseDate(firstNonNull(text(certificate, "notValidAfter"), text(material, "expirationDate"))),
                text(certificate, "issuerName"),
                text(certificate, "subjectName"),
                text(certificate, "certificateFormat"),
                algorithmRef,
                null,
                null,
                text(algorithm, "executionEnvironment"),
                text(algorithm, "implementationPlatform"),
                strings(algorithm, "certificationLevel", "certificationLevels"),
                text(material, "id"),
                text(certificate, "serialNumber"),
                CbomSourceLocations.extract(component),
                ikev2TransformTypes(protocol));
    }

    static CbomAssetType assetType(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("cryptoProperties.assetType is required");
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "algorithm" -> CbomAssetType.ALGORITHM;
            case "certificate" -> CbomAssetType.CERTIFICATE;
            case "protocol" -> CbomAssetType.PROTOCOL;
            case "related-crypto-material" -> CbomAssetType.RELATED_CRYPTO_MATERIAL;
            default -> throw new IllegalArgumentException("Unsupported cryptoProperties.assetType: " + raw);
        };
    }

    private static String cipherSuites(JsonNode protocol) {
        List<JsonNode> suites = items(protocol, "cipherSuites", "cipherSuite");
        if (suites.isEmpty()) {
            return null;
        }
        ArrayNode normalized = JsonNodeFactory.instance.arrayNode();
        for (JsonNode suite : suites) {
            ObjectNode out = normalized.addObject();
            out.put("name", text(suite, "name"));
            out.set("algorithms", arrayOf(strings(suite, "algorithms", "algorithm")));
            out.set("identifiers", arrayOf(strings(suite, "identifiers", "identifier")));
            List<String> groups = strings(suite, "tlsGroups", "group");
            if (!groups.isEmpty()) out.set("tlsGroups", arrayOf(groups));
            List<String> schemes = strings(suite, "tlsSignatureSchemes", "signatureScheme");
            if (!schemes.isEmpty()) out.set("tlsSignatureSchemes", arrayOf(schemes));
        }
        return normalized.toString();
    }

    /** Each transform as the document gives it: an object in 1.7, or a plain algorithm reference (1.6, deprecated in 1.7). */
    private static String ikev2TransformTypes(JsonNode protocol) {
        JsonNode declared = protocol.path("ikev2TransformTypes");
        if (!declared.isObject()) return null;
        ObjectNode normalized = JsonNodeFactory.instance.objectNode();
        for (String type : List.of("encr", "prf", "integ", "ke", "auth")) {
            ArrayNode methods = JsonNodeFactory.instance.arrayNode();
            for (JsonNode method : items(declared, type, null)) {
                if (method.isTextual()) {
                    if (!method.asText().isBlank()) methods.add(method.asText().trim());
                    continue;
                }
                ObjectNode out = JsonNodeFactory.instance.objectNode();
                if (text(method, "name") != null) out.put("name", text(method, "name"));
                if (integer(method, "keyLength") != null) out.put("keyLength", integer(method, "keyLength"));
                if (integer(method, "group") != null) out.put("group", integer(method, "group"));
                if (text(method, "algorithm") != null) out.put("algorithm", text(method, "algorithm"));
                if (!out.isEmpty()) methods.add(out);
            }
            if (!methods.isEmpty()) normalized.set(type, methods);
        }
        if (text(declared, "esn") != null) normalized.put("esn", Boolean.parseBoolean(text(declared, "esn")));
        return normalized.isEmpty() ? null : normalized.toString();
    }

    private static ArrayNode arrayOf(List<String> values) {
        ArrayNode array = JsonNodeFactory.instance.arrayNode();
        values.forEach(array::add);
        return array;
    }

    private static boolean declaredCryptoLibrary(JsonNode properties) {
        for (JsonNode property : items(properties, null, "property")) {
            if ("scoutgrid:cbom:crypto-library".equals(text(property, "name"))
                    && "true".equals(text(property, "value"))) return true;
        }
        return false;
    }

    private static Map<String, String> properties(JsonNode properties) {
        Map<String, String> result = new TreeMap<>();
        for (JsonNode property : items(properties, null, "property")) {
            String name = text(property, "name");
            String value = text(property, "value");
            if (name == null || value == null) {
                continue;
            }
            String key = name.trim();
            int colon = key.lastIndexOf(':');
            if (colon >= 0 && colon < key.length() - 1) {
                key = key.substring(colon + 1);
            }
            result.put(key, value.trim());
        }
        return result;
    }

    /**
     * Elements of a list. JSON gives an array; XML gives an object whose singular child element
     * holds the items (or a single object). {@code field} is the list's own name, or null when the node
     * is already the list.
     */
    private static List<JsonNode> items(JsonNode parent, String field, String singular) {
        JsonNode list = field == null ? parent : parent == null ? null : parent.get(field);
        List<JsonNode> out = new ArrayList<>();
        if (list == null || list.isNull() || list.isMissingNode()) {
            return out;
        }
        if (list.isArray()) {
            list.forEach(out::add);
            return out;
        }
        if (singular != null && list.isObject() && list.has(singular)) {
            return items(list, singular, null);
        }
        if (list.isObject() || list.isTextual()) {
            out.add(list);
        }
        return out;
    }

    private static List<String> strings(JsonNode parent, String field, String singular) {
        List<String> out = new ArrayList<>();
        for (JsonNode item : items(parent, field, singular)) {
            String value = item.isTextual() ? item.asText() : item.isObject() ? text(item, "value") : null;
            if (value != null && !value.isBlank()) {
                out.add(value.trim());
            }
        }
        return out;
    }

    private static String text(JsonNode node, String field) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        JsonNode value = node.get(field);
        if (value == null || value.isNull() || value.isContainerNode()) {
            return null;
        }
        String text = value.asText(null);
        return text == null || text.isBlank() ? null : text.trim();
    }

    private static Integer integer(JsonNode node, String field) {
        String raw = text(node, field);
        if (raw == null) {
            return null;
        }
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static LocalDate parseDate(String raw) {
        if (raw == null) {
            return null;
        }
        try {
            return LocalDate.parse(raw);
        } catch (DateTimeParseException ignored) {
            // fall through to date-time
        }
        try {
            return OffsetDateTime.parse(raw).toLocalDate();
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    private static String firstNonNull(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    private static String fingerprint(String bomRef, String name, CbomAssetType assetType, String primitive,
                                      String componentType, String description) {
        String basis = bomRef != null && !bomRef.isBlank()
                ? bomRef
                : name + "|" + assetType + "|" + primitive + "|" + componentType + "|" + description;
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(basis.getBytes(StandardCharsets.UTF_8));
            StringBuilder builder = new StringBuilder("sha256:");
            for (byte b : hash) {
                builder.append(String.format("%02x", b));
            }
            return builder.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    private static boolean looksLikeXml(byte[] content) {
        String prefix = new String(content, 0, Math.min(content.length, 100), StandardCharsets.UTF_8).trim();
        return prefix.startsWith("<");
    }
}
