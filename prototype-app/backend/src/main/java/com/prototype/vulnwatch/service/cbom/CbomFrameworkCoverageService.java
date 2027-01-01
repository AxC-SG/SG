package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import com.prototype.vulnwatch.domain.Tenant;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

/**
 * How many applications line up with each supported framework. An application's public-key and post-quantum answer is the
 * readiness decision taken under that framework's profile; {@link CbomFrameworkResults} adds what readiness does not ask,
 * such as AES key sizes. Calculated on request from current evidence, so it stores nothing and cannot go stale.
 *
 * <p>Algorithms a CBOM lists are evidence of alignment, not proof of compliance.
 */
@Service
public class CbomFrameworkCoverageService {

    /** NOT_ALIGNED: a known use the framework does not accept. UNKNOWN: none, but the evidence is missing or incomplete. */
    public enum Alignment { ALIGNED, NOT_ALIGNED, UNKNOWN }

    public record ApplicationResult(UUID id, String name, Alignment result, List<String> reasons) { }

    /**
     * {@code alignedPercent} is the share of decided applications that are aligned, null when none is decided;
     * {@code evidencePercent} is the share of all applications that could be decided.
     */
    public record FrameworkCoverage(String id, String name, String title, String source, String citationUrl, int total, int aligned,
                                    int notAligned, int unknown, Integer alignedPercent, int evidencePercent,
                                    List<ApplicationResult> applications) { }

    public record Coverage(Instant generatedAt, int resultsVersion, String rulePackageVersion, List<FrameworkCoverage> frameworks) { }

    private static final String VULNERABLE_RULE = "CBOM-QUANTUM-VULNERABLE", WEAK_RULE = "CBOM-WEAK-ALGORITHM";

    private final JdbcTemplate jdbc;
    private final CbomPolicyCatalog policy;
    private final CbomApplicationReadinessService readiness;
    private final PqcPolicyProfileService profiles;
    private final CryptoLibraryCatalogService libraries;
    private final CbomRulePackageService packages;

    public CbomFrameworkCoverageService(JdbcTemplate jdbc, CbomPolicyCatalog policy, CbomApplicationReadinessService readiness,
                                        PqcPolicyProfileService profiles, CryptoLibraryCatalogService libraries, CbomRulePackageService packages) {
        this.jdbc = jdbc;
        this.policy = policy;
        this.readiness = readiness;
        this.profiles = profiles;
        this.libraries = libraries;
        this.packages = packages;
    }

    private record Application(UUID id, String name) { }

    /** A used algorithm, protocol or secret key. A key's {@code component} is the algorithm it names, null when it names none. */
    record Use(String label, CbomComponent component) { }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Coverage coverage(Tenant tenant) {
        CbomFrameworkResults results = policy.frameworks();
        CbomRulePackageRegistry.RulePackage rules = packages.context(tenant).rulePackage();
        List<PqcPolicyProfileService.Profile> against = results.frameworks().stream().map(framework -> policy.profile(framework.id())).toList();
        int maxEvidenceAge = profiles.selection(tenant).maxEvidenceAgeDays();
        var catalog = libraries.catalog();
        var overrides = libraries.overrides(tenant);
        List<Application> applications = jdbc.query("""
                select id, name from assets where tenant_id = ? and state = 'ACTIVE' and type = 'APPLICATION' order by name, id
                """, (rs, row) -> new Application(rs.getObject(1, UUID.class), rs.getString(2)), tenant.getId());
        Map<UUID, List<Use>> symmetric = symmetricUses(tenant);
        Map<String, List<ApplicationResult>> byFramework = new LinkedHashMap<>();
        for (Application application : applications) {
            var states = readiness.assess(tenant, application.id(), against, maxEvidenceAge, catalog, overrides);
            List<Use> uses = symmetric.getOrDefault(application.id(), List.of());
            for (CbomFrameworkResults.Framework framework : results.frameworks()) {
                byFramework.computeIfAbsent(framework.id(), key -> new ArrayList<>()).add(
                        judge(application.id(), application.name(), framework.id(), states.get(framework.id()), uses, results, rules.identity()));
            }
        }
        return new Coverage(Instant.now(), results.version(), rules.version(), results.frameworks().stream()
                .map(framework -> summarise(framework, byFramework.getOrDefault(framework.id(), List.of()))).toList());
    }

    static FrameworkCoverage summarise(CbomFrameworkResults.Framework framework, List<ApplicationResult> applications) {
        int aligned = count(applications, Alignment.ALIGNED), notAligned = count(applications, Alignment.NOT_ALIGNED);
        int total = applications.size(), decided = aligned + notAligned;
        return new FrameworkCoverage(framework.id(), framework.name(), framework.title(), framework.source(), framework.citationUrl(), total,
                aligned, notAligned, total - decided, decided == 0 ? null : Math.round(100f * aligned / decided),
                total == 0 ? 0 : Math.round(100f * decided / total), applications);
    }

    private static int count(List<ApplicationResult> applications, Alignment result) {
        return (int) applications.stream().filter(application -> application.result() == result).count();
    }

    /** One known use that is not accepted decides; otherwise any gap leaves the application unknown. */
    static ApplicationResult judge(UUID id, String name, String frameworkId, CbomApplicationReadinessService.Readiness state,
                                   List<Use> symmetric, CbomFrameworkResults results, CbomAlgorithmIdentity table) {
        Set<String> against = new LinkedHashSet<>(), gaps = new LinkedHashSet<>();
        for (CbomApplicationReadinessService.Blocker blocker : state.blockers()) {
            String rule = switch (blocker.kind()) {
                case "VULNERABLE_KEY_ESTABLISHMENT", "VULNERABLE_SIGNATURE" -> VULNERABLE_RULE;
                case "WEAK_ALGORITHM" -> WEAK_RULE;
                default -> null;
            };
            boolean profileRefuses = blocker.kind().equals("PRE_STANDARD_PQC") || blocker.kind().equals("ALGORITHM_NOT_ACCEPTED");
            if (profileRefuses) against.add(blocker.detail());
            else if (rule == null) gaps.add(blocker.detail());
            else collect(results.rule(rule, frameworkId), blocker.detail(), against, gaps);
        }
        for (Use use : symmetric) {
            if (use.component() == null) {
                gaps.add(use.label() + ": the CBOM does not state which algorithm uses this key.");
                continue;
            }
            boolean protocol = use.component().getAssetType() == CbomAssetType.PROTOCOL;
            for (CbomComponent option : protocol ? CbomProtocolDetails.symmetricOptions(use.component()) : List.of(use.component())) {
                String label = protocol ? use.label() + " allows " + option.getName() : use.label();
                var identity = table.resolve(option).orElse(null);
                if (identity == null) {
                    // An unrecognised algorithm of its own is already a readiness gap; a protocol option is not.
                    if (protocol) gaps.add(label + ": it is not recognised.");
                    continue;
                }
                if (identity.baseClass() != CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC) continue;
                collect(results.symmetric(frameworkId, identity.family(), option.getName(), option.getParameterSetIdentifier(), identity.keySize()),
                        label, against, gaps);
            }
        }
        boolean notReady = state.state() == CbomApplicationReadinessService.State.QUANTUM_VULNERABLE
                || state.state() == CbomApplicationReadinessService.State.CLASSICALLY_WEAK
                || state.state() == CbomApplicationReadinessService.State.IN_TRANSITION;
        if (!against.isEmpty() || notReady) return new ApplicationResult(id, name, Alignment.NOT_ALIGNED, List.copyOf(against));
        if (state.state() == CbomApplicationReadinessService.State.NO_CRYPTO_EVIDENCE) {
            return new ApplicationResult(id, name, Alignment.UNKNOWN, List.of("No CBOM describes the cryptography this application uses."));
        }
        if (!gaps.isEmpty() || state.state() != CbomApplicationReadinessService.State.PQC_READY) {
            return new ApplicationResult(id, name, Alignment.UNKNOWN, List.copyOf(gaps));
        }
        return new ApplicationResult(id, name, Alignment.ALIGNED, List.of());
    }

    private static void collect(CbomFrameworkResults.Answer answer, String what, Set<String> against, Set<String> gaps) {
        String text = answer.reason() == null ? what : (what.endsWith(".") ? what.substring(0, what.length() - 1) : what) + ": " + answer.reason() + ".";
        switch (answer.result()) {
            case NOT_ACCEPTED -> against.add(text);
            case CONDITIONAL, UNKNOWN -> gaps.add(text);
            case ACCEPTED, NOT_COVERED -> { }
        }
    }

    /**
     * Symmetric algorithms, protocols and secret keys each application uses, without what a library merely offers. A
     * secret key is read as the algorithm it names, with its own size.
     */
    private Map<UUID, List<Use>> symmetricUses(Tenant tenant) {
        Map<UUID, List<Use>> uses = new HashMap<>();
        jdbc.query("""
                select c.asset_id, c.name, c.asset_type, coalesce(c.key_size, alg.key_size) key_size, c.cipher_suites, c.ikev2_transform_types,
                       alg.name alg_name, coalesce(alg.oid, c.oid) oid, coalesce(alg.algorithm_family, c.algorithm_family) algorithm_family,
                       coalesce(alg.parameter_set_identifier, c.parameter_set_identifier) parameter_set_identifier
                  from cbom_components c
                  join bom_ingestion_records b on b.id = c.source_bom_id and b.tenant_id = c.tenant_id and b.bom_type = 'CBOM' and b.status = 'ACTIVE'
                  left join cbom_components alg on c.asset_type = 'RELATED_CRYPTO_MATERIAL' and alg.id = c.algorithm_ref_id and alg.tenant_id = c.tenant_id
                 where c.tenant_id = ? and c.active
                   and (c.asset_type = 'ALGORITHM' and c.quantum_class = 'QUANTUM_SAFE_SYMMETRIC' or c.asset_type = 'PROTOCOL'
                        or c.asset_type = 'RELATED_CRYPTO_MATERIAL' and lower(c.component_type) = 'secret-key')
                   and not exists (select 1 from cbom_relationships r where r.tenant_id = c.tenant_id
                        and r.source_bom_id = c.source_bom_id and r.target_type = 'COMPONENT' and r.target_id = c.id
                        and r.relationship_type in (?, ?))
                 order by c.name, c.id
                """, rs -> {
            String name = rs.getString("name"), algorithm = rs.getString("alg_name");
            boolean key = rs.getString("asset_type").equals(CbomAssetType.RELATED_CRYPTO_MATERIAL.name());
            List<Use> application = uses.computeIfAbsent(rs.getObject("asset_id", UUID.class), id -> new ArrayList<>());
            if (key && algorithm == null) {
                application.add(new Use(name, null));
                return;
            }
            CbomComponent use = new CbomComponent();
            use.setAssetType(CbomAssetType.valueOf(rs.getString("asset_type")));
            use.setName(key ? algorithm : name);
            use.setKeySize((Integer) rs.getObject("key_size"));
            use.setCipherSuites(rs.getString("cipher_suites"));
            use.setIkev2TransformTypes(rs.getString("ikev2_transform_types"));
            use.setOid(rs.getString("oid"));
            use.setAlgorithmFamily(rs.getString("algorithm_family"));
            use.setParameterSetIdentifier(rs.getString("parameter_set_identifier"));
            application.add(new Use(name, use));
        }, tenant.getId(), CbomRelationshipExtractor.LIBRARY_CAPABILITY, CbomRelationshipExtractor.HYBRID_PART);
        return uses;
    }
}
