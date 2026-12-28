package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomRelationship;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.CbomComponentRepository;
import com.prototype.vulnwatch.repo.CbomRelationshipRepository;
import com.prototype.vulnwatch.service.AuditEventService;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Merged CBOM export (plan B8): the active CBOMs of one application as one CycloneDX document. Components are rebuilt
 * from what was stored (the source documents are not kept), deduplicated by canonical identity, and each keeps its
 * source documents in {@code scoutgrid:source-bom} properties. The declared relationships are written back, so that
 * importing the export again still tells what the application uses from what a library merely offers. The result is validated against the requested schema.
 */
@Service
public class CbomExportService {

    public static final String SOURCE_PROPERTY = "scoutgrid:source-bom";
    private static final String APPLICATION_REF = "application";

    public static class ExportInvalidException extends IllegalStateException {
        private final List<CbomSchemaValidator.Issue> issues;

        public ExportInvalidException(List<CbomSchemaValidator.Issue> issues) {
            super("The merged CBOM did not validate: " + issues.size() + " issues.");
            this.issues = List.copyOf(issues);
        }

        public List<CbomSchemaValidator.Issue> issues() { return issues; }
    }

    private final JdbcTemplate jdbc;
    private final CbomComponentRepository components;
    private final CbomRelationshipRepository relationships;
    private final ObjectMapper mapper;
    private final AuditEventService audit;

    public CbomExportService(JdbcTemplate jdbc, CbomComponentRepository components, CbomRelationshipRepository relationships,
                             ObjectMapper mapper, AuditEventService audit) {
        this.jdbc = jdbc;
        this.components = components;
        this.relationships = relationships;
        this.mapper = mapper;
        this.audit = audit;
    }

    /** Empty when the tenant has no such active asset. */
    @Transactional
    public Optional<JsonNode> export(Tenant tenant, UUID assetId, String specVersion) {
        String spec = specVersion == null || specVersion.isBlank() ? "1.6" : specVersion.trim();
        if (!CbomSchemaValidator.SUPPORTED_SPEC_VERSIONS.contains(spec)) {
            throw new IllegalArgumentException("specVersion must be one of " + CbomSchemaValidator.SUPPORTED_SPEC_VERSIONS + ".");
        }
        List<Map<String, Object>> asset = jdbc.queryForList(
                "select name, identifier from assets where tenant_id = ? and id = ? and state = 'ACTIVE'", tenant.getId(), assetId);
        if (asset.isEmpty()) return Optional.empty();
        List<UUID> boms = jdbc.queryForList("""
                select id from bom_ingestion_records where tenant_id = ? and asset_id = ? and bom_type = 'CBOM' and status = 'ACTIVE'
                 order by ingested_at, id
                """, UUID.class, tenant.getId(), assetId);
        Map<String, Merged> merged = new LinkedHashMap<>();
        Links links = new Links();
        for (UUID bom : boms) {
            List<CbomComponent> stored = components.findByTenant_IdAndSourceBom_IdAndActiveTrue(tenant.getId(), bom);
            for (CbomComponent component : stored) {
                Merged entry = merged.computeIfAbsent(identity(component), key -> new Merged(component, new ArrayList<>()));
                entry.sources().add(bom);
                links.add(bom, component, entry);
            }
            links.add(stored, relationships.findComponentEdges(tenant.getId(), bom));
        }
        ObjectNode document = build(spec, (String) asset.get(0).get("name"), (String) asset.get(0).get("identifier"), merged, links);
        CbomSchemaValidator.Result result = CbomSchemaValidator.validate(document);
        if (!result.valid()) throw new ExportInvalidException(result.issues());
        audit.record("cbom.application.exported", "asset", assetId.toString(),
                "{\"specVersion\":\"" + spec + "\",\"components\":" + merged.size() + ",\"sourceBoms\":" + boms.size() + "}");
        return Optional.of(document);
    }

    private record Merged(CbomComponent component, List<UUID> sources) {
        String ref() {
            String own = component.getBomRef() != null ? component.getBomRef() : component.getId().toString();
            return sources.get(0).toString().substring(0, 8) + ":" + own;
        }
    }

    /** The stored relationships of the merged documents, restated between the components of the export. */
    private static final class Links {
        private final Map<UUID, String> refs = new HashMap<>();
        private final Map<String, String> declaredRefs = new HashMap<>();
        private final Set<String> used = new LinkedHashSet<>();
        /** Source ref, then relationship type, then target refs. */
        private final Map<String, Map<String, Set<String>>> targets = new LinkedHashMap<>();

        void add(UUID bom, CbomComponent component, Merged entry) {
            refs.put(component.getId(), entry.ref());
            if (component.getBomRef() != null) declaredRefs.put(bom + "|" + component.getBomRef(), entry.ref());
        }

        /**
         * One document's relationships. The application depends on everything the document shows in use. What a library
         * only offers, and what appears only as one half of a hybrid, is left to the library or the hybrid.
         */
        void add(List<CbomComponent> stored, List<CbomRelationship> declared) {
            Set<UUID> indirect = new HashSet<>();
            for (CbomRelationship r : declared) {
                boolean part = CbomRelationshipExtractor.HYBRID_PART.equals(r.getRelationshipType());
                if (part || CbomRelationshipExtractor.LIBRARY_CAPABILITY.equals(r.getRelationshipType())) {
                    indirect.add(r.getTargetId());
                    continue;
                }
                String source = refs.get(r.getSourceId());
                String target = refs.get(r.getTargetId());
                if (source != null && target != null && !source.equals(target)) add(source, r.getRelationshipType(), target);
            }
            for (CbomComponent component : stored) if (!indirect.contains(component.getId())) used.add(refs.get(component.getId()));
        }

        private void add(String source, String type, String target) {
            targets.computeIfAbsent(source, key -> new TreeMap<>()).computeIfAbsent(type, key -> new LinkedHashSet<>()).add(target);
        }

        /** Takes the relationships of one type out, so that what remains is written to the dependency graph. */
        List<String> take(String source, String type) {
            Set<String> found = targets.getOrDefault(source, Map.of()).get(type);
            if (found == null) return List.of();
            targets.get(source).remove(type);
            return List.copyOf(found);
        }

        /** Writes the first target as a typed reference; a field holds one, so any others stay plain dependencies. */
        void single(ObjectNode node, String field, String source, String type) {
            List<String> found = take(source, type);
            if (found.isEmpty()) return;
            node.put(field, found.get(0));
            for (String other : found.subList(1, found.size())) add(source, CbomRelationshipExtractor.DEPENDS_ON, other);
        }

        void write(ArrayNode dependencies) {
            entry(dependencies, APPLICATION_REF, used, Set.of());
            targets.forEach((source, types) -> {
                Set<String> dependsOn = new LinkedHashSet<>();
                types.forEach((type, found) -> { if (!CbomRelationshipExtractor.PROVIDES.equals(type)) dependsOn.addAll(found); });
                entry(dependencies, source, dependsOn, types.getOrDefault(CbomRelationshipExtractor.PROVIDES, Set.of()));
            });
        }

        private static void entry(ArrayNode dependencies, String ref, Set<String> dependsOn, Set<String> provides) {
            if (dependsOn.isEmpty() && provides.isEmpty()) return;
            ObjectNode node = dependencies.addObject().put("ref", ref);
            if (!dependsOn.isEmpty()) dependsOn.forEach(node.putArray("dependsOn")::add);
            if (!provides.isEmpty()) provides.forEach(node.putArray("provides")::add);
        }
    }

    /** Canonical identity: the same algorithm, certificate, protocol, material or library declared twice is one component. */
    static String identity(CbomComponent c) {
        return String.join("|", String.valueOf(c.getAssetType()), lower(c.getName()), lower(c.getPrimitive()),
                lower(c.getParameterSetIdentifier()), String.valueOf(c.getKeySize()), lower(c.getCurve()), lower(c.getMode()),
                lower(c.getPadding()), lower(c.getProtocolVersion()), lower(c.getComponentType()), lower(c.getLibraryPurl()),
                lower(c.getLibraryVersion()), lower(c.getSubject()), lower(c.getIssuer()), String.valueOf(c.getNotAfter()));
    }

    private ObjectNode build(String spec, String appName, String appIdentifier, Map<String, Merged> merged, Links links) {
        ObjectNode root = mapper.createObjectNode();
        root.put("bomFormat", "CycloneDX");
        root.put("specVersion", spec);
        root.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        root.put("version", 1);
        ObjectNode metadata = root.putObject("metadata");
        metadata.put("timestamp", Instant.now().toString());
        ObjectNode app = metadata.putObject("component");
        app.put("type", "application");
        app.put("bom-ref", APPLICATION_REF);
        app.put("name", appName);
        if (appIdentifier != null) app.putArray("properties").addObject().put("name", "scoutgrid:asset-identifier").put("value", appIdentifier);
        ArrayNode out = root.putArray("components");
        for (Merged entry : merged.values()) out.add(component(entry, links));
        links.write(root.putArray("dependencies"));
        return root;
    }

    private ObjectNode component(Merged entry, Links links) {
        CbomComponent c = entry.component();
        ObjectNode node = mapper.createObjectNode();
        String ref = entry.ref();
        node.put("bom-ref", ref);
        node.put("name", c.getName());
        JsonNode locations = CbomSourceLocations.read(c.getSourceLocations());
        if (!locations.isEmpty()) {
            for (JsonNode location : locations) ((ObjectNode) location).remove("endLine");
            node.putObject("evidence").set("occurrences", locations);
        }
        if (c.getAssetType() == CbomAssetType.UNKNOWN) {
            // Keep the historical inventory record without inventing a supported cryptographic asset type.
            node.put("type", "data");
        } else if (c.getAssetType() == CbomAssetType.LIBRARY) {
            node.put("type", "library");
            if (c.getLibraryVersion() != null) node.put("version", c.getLibraryVersion());
            if (c.getLibraryPurl() != null) node.put("purl", c.getLibraryPurl());
        } else {
            node.put("type", "cryptographic-asset");
            ObjectNode crypto = node.putObject("cryptoProperties");
            switch (c.getAssetType()) {
                case ALGORITHM -> {
                    crypto.put("assetType", "algorithm");
                    ObjectNode algorithm = crypto.putObject("algorithmProperties");
                    put(algorithm, "primitive", c.getPrimitive());
                    put(algorithm, "parameterSetIdentifier", c.getParameterSetIdentifier());
                    put(algorithm, "curve", c.getCurve());
                    put(algorithm, "mode", c.getMode());
                    put(algorithm, "padding", c.getPadding());
                    if (c.getCryptoFunctions() != null && c.getCryptoFunctions().length > 0) {
                        ArrayNode functions = algorithm.putArray("cryptoFunctions");
                        for (String function : c.getCryptoFunctions()) functions.add(function);
                    }
                    put(algorithm, "executionEnvironment", c.getExecutionEnvironment());
                    put(algorithm, "implementationPlatform", c.getImplementationPlatform());
                    if (c.getCertificationLevels() != null && c.getCertificationLevels().length > 0) {
                        ArrayNode levels = algorithm.putArray("certificationLevel");
                        for (String level : c.getCertificationLevels()) levels.add(level);
                    }
                    if (c.getClassicalSecurityLevel() != null) algorithm.put("classicalSecurityLevel", c.getClassicalSecurityLevel());
                    if (c.getNistQuantumSecurityLevel() != null) algorithm.put("nistQuantumSecurityLevel", c.getNistQuantumSecurityLevel());
                }
                case CERTIFICATE -> {
                    crypto.put("assetType", "certificate");
                    ObjectNode certificate = crypto.putObject("certificateProperties");
                    put(certificate, "subjectName", c.getSubject());
                    put(certificate, "issuerName", c.getIssuer());
                    put(certificate, "notValidBefore", dateTime(c.getNotBefore()));
                    put(certificate, "notValidAfter", dateTime(c.getNotAfter()));
                    put(certificate, "certificateFormat", c.getCertificateFormat());
                    put(certificate, "serialNumber", c.getSerialNumber());
                    links.single(certificate, "signatureAlgorithmRef", ref, CbomRelationshipExtractor.USES_ALGORITHM);
                    links.single(certificate, "subjectPublicKeyRef", ref, CbomRelationshipExtractor.CERTIFIES_KEY);
                }
                case PROTOCOL -> {
                    crypto.put("assetType", "protocol");
                    ObjectNode protocol = crypto.putObject("protocolProperties");
                    put(protocol, "type", c.getComponentType());
                    put(protocol, "version", c.getProtocolVersion());
                    Set<String> inSuites = new HashSet<>();
                    JsonNode suites = cipherSuites(c.getCipherSuites(), entry.sources().get(0), links, inSuites);
                    if (suites != null) protocol.set("cipherSuites", suites);
                    List<String> algorithms = new ArrayList<>(links.take(ref, CbomRelationshipExtractor.USES_ALGORITHM));
                    algorithms.removeAll(inSuites);
                    if (!algorithms.isEmpty()) algorithms.forEach(protocol.putArray("cryptoRefArray")::add);
                }
                default -> {
                    crypto.put("assetType", "related-crypto-material");
                    ObjectNode material = crypto.putObject("relatedCryptoMaterialProperties");
                    put(material, "type", c.getComponentType());
                    put(material, "id", c.getMaterialId());
                    if (c.getKeySize() != null) material.put("size", c.getKeySize());
                    put(material, "format", c.getFormat());
                    put(material, "state", c.getState());
                    links.single(material, "algorithmRef", ref, CbomRelationshipExtractor.USES_ALGORITHM);
                    List<String> custody = links.take(ref, CbomRelationshipExtractor.SECURED_BY);
                    if (!custody.isEmpty()) material.putObject("securedBy").put("algorithmRef", custody.get(0));
                    for (String other : custody.subList(Math.min(1, custody.size()), custody.size())) {
                        links.add(ref, CbomRelationshipExtractor.DEPENDS_ON, other);
                    }
                }
            }
            put(crypto, "oid", c.getOid());
        }
        ArrayNode properties = node.putArray("properties");
        if (c.getAssetType() == CbomAssetType.UNKNOWN) {
            properties.addObject().put("name", "scoutgrid:historical-asset-type").put("value", "UNKNOWN");
        }
        for (UUID source : entry.sources()) properties.addObject().put("name", SOURCE_PROPERTY).put("value", source.toString());
        return node;
    }

    /** The stored cipher suites, their algorithm references renamed to the refs used in this export. */
    private JsonNode cipherSuites(String json, UUID bom, Links links, Set<String> referenced) {
        if (json == null || json.isBlank()) return null;
        try {
            JsonNode node = mapper.readTree(json);
            if (!node.isArray() || node.isEmpty()) return null;
            for (JsonNode suite : node) {
                if (!(suite instanceof ObjectNode fields) || !suite.path("algorithms").isArray()) continue;
                Set<String> renamed = new LinkedHashSet<>();
                for (JsonNode algorithm : suite.path("algorithms")) {
                    String ref = links.declaredRefs.get(bom + "|" + algorithm.asText());
                    if (ref != null) renamed.add(ref);
                }
                fields.remove("algorithms");
                if (!renamed.isEmpty()) renamed.forEach(fields.putArray("algorithms")::add);
                referenced.addAll(renamed);
            }
            return node;
        } catch (java.io.IOException e) {
            return null;
        }
    }

    private static void put(ObjectNode node, String field, String value) {
        if (value != null && !value.isBlank()) node.put(field, value);
    }

    private static String dateTime(LocalDate date) {
        return date == null ? null : date + "T00:00:00Z";
    }

    private static String lower(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }
}
