package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.CbomComponentRepository;
import com.prototype.vulnwatch.service.AuditEventService;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Merged CBOM export (plan B8): the active CBOMs of one application as one CycloneDX document. Components are rebuilt
 * from what was stored (the source documents are not kept), deduplicated by canonical identity, and each keeps its
 * source documents in {@code scoutgrid:source-bom} properties. The result is validated against the requested schema.
 */
@Service
public class CbomExportService {

    public static final String SOURCE_PROPERTY = "scoutgrid:source-bom";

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
    private final ObjectMapper mapper;
    private final AuditEventService audit;

    public CbomExportService(JdbcTemplate jdbc, CbomComponentRepository components, ObjectMapper mapper, AuditEventService audit) {
        this.jdbc = jdbc;
        this.components = components;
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
        for (UUID bom : boms) {
            for (CbomComponent component : components.findByTenant_IdAndSourceBom_IdAndActiveTrue(tenant.getId(), bom)) {
                merged.computeIfAbsent(identity(component), key -> new Merged(component, new ArrayList<>())).sources().add(bom);
            }
        }
        ObjectNode document = build(spec, (String) asset.get(0).get("name"), (String) asset.get(0).get("identifier"), merged);
        CbomSchemaValidator.Result result = CbomSchemaValidator.validate(document);
        if (!result.valid()) throw new ExportInvalidException(result.issues());
        audit.record("cbom.application.exported", "asset", assetId.toString(),
                "{\"specVersion\":\"" + spec + "\",\"components\":" + merged.size() + ",\"sourceBoms\":" + boms.size() + "}");
        return Optional.of(document);
    }

    private record Merged(CbomComponent component, List<UUID> sources) { }

    /** Canonical identity: the same algorithm, certificate, protocol, material or library declared twice is one component. */
    static String identity(CbomComponent c) {
        return String.join("|", String.valueOf(c.getAssetType()), lower(c.getName()), lower(c.getPrimitive()),
                lower(c.getParameterSetIdentifier()), String.valueOf(c.getKeySize()), lower(c.getCurve()), lower(c.getMode()),
                lower(c.getPadding()), lower(c.getProtocolVersion()), lower(c.getComponentType()), lower(c.getLibraryPurl()),
                lower(c.getLibraryVersion()), lower(c.getSubject()), lower(c.getIssuer()), String.valueOf(c.getNotAfter()));
    }

    private ObjectNode build(String spec, String appName, String appIdentifier, Map<String, Merged> merged) {
        ObjectNode root = mapper.createObjectNode();
        root.put("bomFormat", "CycloneDX");
        root.put("specVersion", spec);
        root.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        root.put("version", 1);
        ObjectNode metadata = root.putObject("metadata");
        metadata.put("timestamp", Instant.now().toString());
        ObjectNode app = metadata.putObject("component");
        app.put("type", "application");
        app.put("bom-ref", "application");
        app.put("name", appName);
        if (appIdentifier != null) app.putArray("properties").addObject().put("name", "scoutgrid:asset-identifier").put("value", appIdentifier);
        ArrayNode out = root.putArray("components");
        for (Merged entry : merged.values()) out.add(component(entry));
        return root;
    }

    private ObjectNode component(Merged entry) {
        CbomComponent c = entry.component();
        ObjectNode node = mapper.createObjectNode();
        String sourcePrefix = entry.sources().get(0).toString().substring(0, 8);
        node.put("bom-ref", sourcePrefix + ":" + (c.getBomRef() != null ? c.getBomRef() : c.getId().toString()));
        node.put("name", c.getName());
        if (c.getAssetType() == CbomAssetType.LIBRARY) {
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
                }
                case PROTOCOL -> {
                    crypto.put("assetType", "protocol");
                    ObjectNode protocol = crypto.putObject("protocolProperties");
                    put(protocol, "type", c.getComponentType());
                    put(protocol, "version", c.getProtocolVersion());
                    JsonNode suites = cipherSuites(c.getCipherSuites());
                    if (suites != null) protocol.set("cipherSuites", suites);
                }
                default -> {
                    crypto.put("assetType", "related-crypto-material");
                    ObjectNode material = crypto.putObject("relatedCryptoMaterialProperties");
                    put(material, "type", c.getComponentType());
                    put(material, "id", c.getMaterialId());
                    if (c.getKeySize() != null) material.put("size", c.getKeySize());
                    put(material, "format", c.getFormat());
                    put(material, "state", c.getState());
                }
            }
            put(crypto, "oid", c.getOid());
        }
        ArrayNode properties = node.putArray("properties");
        for (UUID source : entry.sources()) properties.addObject().put("name", SOURCE_PROPERTY).put("value", source.toString());
        return node;
    }

    private JsonNode cipherSuites(String json) {
        if (json == null || json.isBlank()) return null;
        try {
            JsonNode node = mapper.readTree(json);
            return node.isArray() && !node.isEmpty() ? node : null;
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
