package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Metadata-only reporting. No assessment writes or secret/key bytes are selected. */
@Service
public class CbomInventoryReportsService {
    private final JdbcTemplate jdbc;
    public CbomInventoryReportsService(JdbcTemplate jdbc) { this.jdbc = jdbc; }
    public record Report(Instant generatedAt, List<Map<String, Object>> components,
                         List<Map<String, Object>> applications) { }

    @Transactional(readOnly = true, isolation = org.springframework.transaction.annotation.Isolation.REPEATABLE_READ)
    public Report read(UUID tenantId, UUID applicationId) {
        String scope = applicationId == null ? "" : " and a.id = ?";
        Object[] args = applicationId == null ? new Object[]{tenantId} : new Object[]{tenantId, applicationId};
        var components = jdbc.queryForList("""
            select c.id::text id, a.id::text application_id, a.name application,
                   c.name, c.asset_type, c.primitive, c.key_size, c.curve, c.quantum_class,
                   c.crypto_function_class, c.not_after::text not_after,
                   c.algorithm_ref_id::text algorithm_ref,
                   algs.names algorithm_name, c.component_type, c.source_locations::text source_locations,
                   c.library_purl, c.library_version, b.document_name source_document,
                   c.oid, c.algorithm_family declared_family, c.parameter_set_identifier, algs.ids algorithm_ids
            from cbom_components c
            join bom_ingestion_records b on b.id=c.source_bom_id and b.tenant_id=c.tenant_id and b.status='ACTIVE'
            join assets a on a.id=c.asset_id and a.tenant_id=c.tenant_id and a.state='ACTIVE'
            left join lateral (
                select string_agg(distinct alg.name, ', ' order by alg.name) names, string_agg(distinct alg.id::text, ',') ids
                  from cbom_components alg
                 where alg.tenant_id=c.tenant_id and alg.source_bom_id=c.source_bom_id and alg.active
                   and alg.asset_type='ALGORITHM'
                   and (alg.id=c.algorithm_ref_id or exists (
                     select 1 from cbom_relationships rel
                      where rel.tenant_id=c.tenant_id and rel.source_bom_id=c.source_bom_id
                        and rel.source_id=c.id and rel.target_id=alg.id
                        and rel.relationship_type='USES_ALGORITHM'
                        and (rel.valid_until is null or rel.valid_until > current_timestamp)))) algs on true
            where c.tenant_id=? and c.active
            """ + scope + " order by a.name, c.name, c.id", args);
        var applications = jdbc.queryForList("""
            select a.id::text id, a.name, coalesce(r.state,'NOT_ASSESSED') state,
                   r.confidence, r.library_status, r.blocker_count, r.computed_at::text assessed_at
            from assets a left join cbom_application_readiness r on r.asset_id=a.id and r.tenant_id=a.tenant_id
            where a.tenant_id=? and a.state='ACTIVE' and a.type='APPLICATION'
            """ + scope + " order by a.name", args);
        return new Report(Instant.now(), describe(components), applications);
    }

    /**
     * Adds {@code algorithm_family} and {@code key_strength} to each row. Both come from the packaged identity table,
     * the one the classifier uses, so ML-DSA-65 and ML-DSA group together and an OID given as a name groups with the
     * algorithm it stands for. Either stays null when the table or the declaration does not say.
     */
    static List<Map<String, Object>> describe(List<Map<String, Object>> rows) {
        CbomAlgorithmIdentity table = CbomRiskEngine.baseline().identity();
        Map<String, Resolved> algorithms = new HashMap<>();
        for (Map<String, Object> row : rows) {
            if ("ALGORITHM".equals(row.get("asset_type"))) algorithms.put(text(row, "id"), resolve(row, table));
        }
        List<Map<String, Object>> described = new ArrayList<>(rows.size());
        for (Map<String, Object> row : rows) {
            Map<String, Object> copy = new LinkedHashMap<>(row);
            Resolved own = algorithms.get(text(row, "id"));
            List<Resolved> used = own != null ? List.of(own) : referenced(text(row, "algorithm_ids"), algorithms);
            copy.put("algorithm_family", used.isEmpty() ? null
                    : used.stream().map(Resolved::family).distinct().sorted().collect(Collectors.joining(", ")));
            Object size = row.get("key_size");
            String curve = text(row, "curve");
            copy.put("key_strength", size != null ? size + " bits" : curve != null && !curve.isBlank() ? curve
                    : used.size() == 1 ? used.get(0).strength() : null);
            List.of("oid", "declared_family", "parameter_set_identifier", "algorithm_ids").forEach(copy::remove);
            described.add(copy);
        }
        return described;
    }

    private record Resolved(String family, String strength) { }

    private static List<Resolved> referenced(String ids, Map<String, Resolved> algorithms) {
        if (ids == null || ids.isBlank()) return List.of();
        return Arrays.stream(ids.split(",")).map(algorithms::get).filter(Objects::nonNull).toList();
    }

    private static Resolved resolve(Map<String, Object> row, CbomAlgorithmIdentity table) {
        String name = text(row, "name");
        CbomComponent c = new CbomComponent();
        c.setName(name);
        String oid = text(row, "oid");
        // Some generators put the OID in the name field.
        c.setOid(oid == null && name != null && name.matches("\\d+(\\.\\d+){3,}") ? name : oid);
        c.setAlgorithmFamily(text(row, "declared_family"));
        c.setParameterSetIdentifier(text(row, "parameter_set_identifier"));
        c.setCurve(text(row, "curve"));
        if (row.get("key_size") instanceof Number size) c.setKeySize(size.intValue());
        CbomAlgorithmIdentity.Identity identity = table.resolve(c).orElse(null);
        if (identity == null) return new Resolved(name == null ? "Unnamed algorithm" : name, curveStrength(name));
        String strength = identity.keySize() != null ? identity.keySize() + " bits"
                : c.getCurve() != null && !c.getCurve().isBlank() ? c.getCurve() : curveStrength(identity.curve());
        // A post-quantum parameter set fixes the key size, and its name states it (ML-DSA-65).
        boolean postQuantum = identity.baseClass() == CbomQuantumClass.PQC || identity.baseClass() == CbomQuantumClass.HYBRID;
        if (strength == null && postQuantum && name != null && name.matches(".*\\d.*")) strength = name;
        return new Resolved(identity.family(), strength);
    }

    private static String curveStrength(String curveOrName) {
        Integer bits = CbomAlgorithmIdentity.curveBits(curveOrName);
        return bits == null ? null : bits + "-bit curve";
    }

    private static String text(Map<String, Object> row, String key) {
        Object value = row.get(key);
        return value == null ? null : value.toString();
    }
}
