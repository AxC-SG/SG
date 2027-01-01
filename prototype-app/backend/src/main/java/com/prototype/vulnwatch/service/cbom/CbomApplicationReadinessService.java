package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import com.prototype.vulnwatch.domain.Tenant;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Application PQC readiness (plan B4): the single writer of {@code cbom_application_readiness}.
 *
 * <p>An application's state comes from the classified cryptography of its active CBOMs:
 * <ul>
 *   <li>no active CBOM: {@code NO_CRYPTO_EVIDENCE} (crypto libraries in its SBOM make it crypto-blind);</li>
 *   <li>quantum-vulnerable key establishment or signatures with no hybrid or
 *       post-quantum alternative in that function: {@code QUANTUM_VULNERABLE};</li>
 *   <li>classically weak algorithms without quantum-vulnerable assets: {@code CLASSICALLY_WEAK};</li>
 *   <li>quantum-vulnerable algorithms whose functions already have an alternative: {@code IN_TRANSITION};</li>
 *   <li>otherwise decided, but with a post-quantum algorithm the policy profile does not accept: {@code IN_TRANSITION};</li>
 *   <li>incomplete evidence: {@code INSUFFICIENT_EVIDENCE}; otherwise {@code PQC_READY}.</li>
 * </ul>
 * Confidence weighs completeness (share of classified assets the classifier decided), freshness (newest CBOM
 * against the tenant's maximum evidence age) and coverage (SBOM crypto libraries the CBOM also declares).
 */
@Service
public class CbomApplicationReadinessService {

    public enum State { NO_CRYPTO_EVIDENCE, QUANTUM_VULNERABLE, CLASSICALLY_WEAK, IN_TRANSITION, INSUFFICIENT_EVIDENCE, PQC_READY }

    public static final int RECONCILE_BATCH = 500;
    /** Submissions that NIST changed before standardising them; they do not interoperate with the final standards. */
    private static final String PRE_STANDARD_NAMES = "kyber|dilithium|sphincs";
    private static final int NAMES_SHOWN = 5;
    private static final Set<String> HIGH_SENSITIVITY = Set.of("high", "critical", "confidential", "secret", "restricted", "top-secret");

    /**
     * What the policy profile and the identity checks say about the algorithms an application uses: those the profile
     * does not accept, those the CBOM describes too loosely to decide, and those whose fields contradict each other.
     * {@code authentication} counts the signatures its protocols declare, by class, and {@code detailsNotCaptured} names
     * the protocols whose details an older reader discarded.
     */
    public record AlgorithmReview(List<String> excluded, List<String> gaps, List<String> conflicts,
                                  Map<CbomQuantumClass, Integer> authentication, List<String> unknownAuthentication,
                                  List<String> detailsNotCaptured) {
        static final AlgorithmReview NONE = new AlgorithmReview(List.of(), List.of(), List.of());
        public AlgorithmReview(List<String> excluded, List<String> gaps, List<String> conflicts) {
            this(excluded, gaps, conflicts, Map.of(), List.of(), List.of());
        }
        public AlgorithmReview {
            excluded = List.copyOf(excluded);
            gaps = List.copyOf(gaps);
            conflicts = List.copyOf(conflicts);
            authentication = Map.copyOf(authentication);
            unknownAuthentication = List.copyOf(unknownAuthentication);
            detailsNotCaptured = List.copyOf(detailsNotCaptured);
        }
    }

    /** What the CBOMs of one application say, gathered before the pure decision. */
    public record Evidence(List<UUID> sourceBomIds, Instant newestCbomAt,
                           Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                           boolean sensitiveMaterial, Integer dataSecrecyYears,
                           List<CryptoLibraryCatalogService.Assessment> sbomLibraries,
                           Set<String> cbomLibraryKeys, LocalDate nextDeadline,
                           List<CryptoLibraryCatalogService.Assessment> cbomLibraries,
                           List<CryptoLibraryCatalogService.Assessment> unassessedSbomLibraries,
                           int capabilityOnlyAssets,
                           Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> notUsed,
                           int preStandardAssets, List<String> unknownNames, AlgorithmReview algorithms) {
        public Evidence {
            algorithms = algorithms == null ? AlgorithmReview.NONE : algorithms;
            notUsed = notUsed == null ? Map.of() : notUsed;
            unknownNames = unknownNames == null ? List.of() : List.copyOf(unknownNames);
            cbomLibraries = cbomLibraries == null ? List.of() : List.copyOf(cbomLibraries);
            unassessedSbomLibraries = unassessedSbomLibraries == null ? List.of() : List.copyOf(unassessedSbomLibraries);
        }
        Evidence with(AlgorithmReview review) {
            return new Evidence(sourceBomIds, newestCbomAt, counts, sensitiveMaterial, dataSecrecyYears, sbomLibraries, cbomLibraryKeys,
                    nextDeadline, cbomLibraries, unassessedSbomLibraries, capabilityOnlyAssets, notUsed, preStandardAssets, unknownNames, review);
        }
        public Evidence(List<UUID> sourceBomIds, Instant newestCbomAt,
                        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                        boolean sensitiveMaterial, Integer dataSecrecyYears,
                        List<CryptoLibraryCatalogService.Assessment> sbomLibraries,
                        Set<String> cbomLibraryKeys, LocalDate nextDeadline,
                        List<CryptoLibraryCatalogService.Assessment> cbomLibraries,
                        List<CryptoLibraryCatalogService.Assessment> unassessedSbomLibraries,
                        int capabilityOnlyAssets,
                        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> notUsed,
                        int preStandardAssets, List<String> unknownNames) {
            this(sourceBomIds, newestCbomAt, counts, sensitiveMaterial, dataSecrecyYears, sbomLibraries, cbomLibraryKeys,
                    nextDeadline, cbomLibraries, unassessedSbomLibraries, capabilityOnlyAssets, notUsed, preStandardAssets,
                    unknownNames, AlgorithmReview.NONE);
        }
        public Evidence(List<UUID> sourceBomIds, Instant newestCbomAt,
                        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                        boolean sensitiveMaterial, Integer dataSecrecyYears,
                        List<CryptoLibraryCatalogService.Assessment> sbomLibraries,
                        Set<String> cbomLibraryKeys, LocalDate nextDeadline,
                        List<CryptoLibraryCatalogService.Assessment> cbomLibraries,
                        List<CryptoLibraryCatalogService.Assessment> unassessedSbomLibraries) {
            this(sourceBomIds, newestCbomAt, counts, sensitiveMaterial, dataSecrecyYears,
                    sbomLibraries, cbomLibraryKeys, nextDeadline, cbomLibraries, unassessedSbomLibraries, 0);
        }
        public Evidence(List<UUID> sourceBomIds, Instant newestCbomAt,
                        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                        boolean sensitiveMaterial, Integer dataSecrecyYears,
                        List<CryptoLibraryCatalogService.Assessment> sbomLibraries,
                        Set<String> cbomLibraryKeys, LocalDate nextDeadline,
                        List<CryptoLibraryCatalogService.Assessment> cbomLibraries,
                        List<CryptoLibraryCatalogService.Assessment> unassessedSbomLibraries,
                        int capabilityOnlyAssets) {
            this(sourceBomIds, newestCbomAt, counts, sensitiveMaterial, dataSecrecyYears, sbomLibraries, cbomLibraryKeys,
                    nextDeadline, cbomLibraries, unassessedSbomLibraries, capabilityOnlyAssets, Map.of(), 0, List.of(), AlgorithmReview.NONE);
        }
        public Evidence(List<UUID> sourceBomIds, Instant newestCbomAt,
                        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                        boolean sensitiveMaterial, Integer dataSecrecyYears,
                        List<CryptoLibraryCatalogService.Assessment> sbomLibraries,
                        Set<String> cbomLibraryKeys, LocalDate nextDeadline,
                        List<CryptoLibraryCatalogService.Assessment> cbomLibraries) {
            this(sourceBomIds, newestCbomAt, counts, sensitiveMaterial, dataSecrecyYears,
                    sbomLibraries, cbomLibraryKeys, nextDeadline, cbomLibraries, List.of());
        }
        public Evidence(List<UUID> sourceBomIds, Instant newestCbomAt,
                        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                        boolean sensitiveMaterial, Integer dataSecrecyYears,
                        List<CryptoLibraryCatalogService.Assessment> sbomLibraries,
                        Set<String> cbomLibraryKeys, LocalDate nextDeadline) {
            this(sourceBomIds, newestCbomAt, counts, sensitiveMaterial, dataSecrecyYears,
                    sbomLibraries, cbomLibraryKeys, nextDeadline, List.of());
        }
    }

    public record Blocker(String kind, String detail) { }

    public record Readiness(State state, String noEvidenceReason,
                            Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                            int vulnerableKeyEstablishment, int vulnerableSignature, int weakAlgorithms,
                            boolean hndlExposed, int confidence, int completeness, Integer freshnessDays, int coverage,
                            LocalDate nextDeadline, List<Blocker> blockers, CryptoLibraryCatalogService.LibraryStatus libraryStatus,
                            String libraryStatusName, List<CryptoLibraryCatalogService.Assessment> libraries) { }

    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final PqcPolicyProfileService profiles;
    private final CryptoLibraryCatalogService libraries;
    private CbomRulePackageService rulePackages;

    /** The tenant's rule package holds the identity table and the profile eligibility; without one the baseline applies. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setRulePackages(CbomRulePackageService value) { rulePackages = value; }

    private CbomPolicySnapshotService policy;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setPolicy(CbomPolicySnapshotService value) { policy = value; }

    public CbomApplicationReadinessService(JdbcTemplate jdbc, ObjectMapper mapper, PqcPolicyProfileService profiles,
                                           CryptoLibraryCatalogService libraries) {
        this.jdbc = jdbc;
        this.mapper = mapper;
        this.profiles = profiles;
        this.libraries = libraries;
    }

    /** Recomputes one application inside the caller's tenant context and transaction. */
    @Transactional
    public Readiness recompute(Tenant tenant, UUID assetId) {
        PqcPolicyProfileService.Selection selection = profiles.selection(tenant);
        return recompute(tenant, assetId, selection, libraries.catalog(), libraries.overrides(tenant), snapshot(tenant));
    }

    private CbomPolicySnapshotService.Snapshot snapshot(Tenant tenant) { return policy == null ? null : policy.current(tenant); }

    /**
     * Recomputes up to {@link #RECONCILE_BATCH} applications, oldest computation first: every active application
     * asset and every asset with an active CBOM. Returns how many were recomputed.
     */
    @Transactional
    public int recomputeAll(Tenant tenant) {
        return recompute(tenant, jdbc.queryForList("""
                select a.id from assets a
                  left join cbom_application_readiness r on r.asset_id = a.id and r.tenant_id = a.tenant_id
                 where a.tenant_id = ? and a.state = 'ACTIVE'
                   and (a.type = 'APPLICATION' or exists (select 1 from bom_ingestion_records b where b.asset_id = a.id
                        and b.tenant_id = a.tenant_id and b.bom_type = 'CBOM' and b.status = 'ACTIVE'))
                 order by r.computed_at nulls first, a.id
                 limit ?
                """, UUID.class, tenant.getId(), RECONCILE_BATCH));
    }

    /**
     * Recomputes up to {@link #RECONCILE_BATCH} applications last computed with another library catalog or another version
     * of their profile. Results from before the versions were recorded used version 1. Returns how many were recomputed.
     */
    @Transactional
    public int recomputeOutdated(Tenant tenant, int libraryVersion) {
        PqcPolicyProfileService.Selection selection = profiles.selection(tenant);
        return recompute(tenant, jdbc.queryForList("""
                select r.asset_id from cbom_application_readiness r
                  join assets a on a.id = r.asset_id and a.tenant_id = r.tenant_id and a.state = 'ACTIVE'
                 where r.tenant_id = ? and (coalesce(r.library_catalog_version, 1) <> ?
                        or (r.profile_id = ? and coalesce(r.profile_version, 1) <> ?))
                 order by r.computed_at, r.asset_id limit ?
                """, UUID.class, tenant.getId(), libraryVersion, selection.profileId(), selection.profileVersion(), RECONCILE_BATCH));
    }

    private int recompute(Tenant tenant, List<UUID> assets) {
        if (assets.isEmpty()) return 0;
        PqcPolicyProfileService.Selection selection = profiles.selection(tenant);
        List<CryptoLibraryCatalogService.Entry> catalog = libraries.catalog();
        List<CryptoLibraryCatalogService.Override> overrides = libraries.overrides(tenant);
        CbomPolicySnapshotService.Snapshot used = snapshot(tenant);
        for (UUID asset : assets) recompute(tenant, asset, selection, catalog, overrides, used);
        return assets.size();
    }

    /**
     * Recomputes after an SBOM or AI-BOM change, which moves library status and coverage: only for an application, or an
     * asset that already has a readiness row, so hosts and images with SBOMs do not enter the readiness portfolio.
     */
    @Transactional
    public void recomputeIfTracked(Tenant tenant, UUID assetId) {
        Boolean tracked = jdbc.queryForObject("""
                select exists (select 1 from assets a where a.tenant_id = ? and a.id = ? and a.type = 'APPLICATION')
                    or exists (select 1 from cbom_application_readiness r where r.tenant_id = ? and r.asset_id = ?)
                """, Boolean.class, tenant.getId(), assetId, tenant.getId(), assetId);
        if (Boolean.TRUE.equals(tracked)) recompute(tenant, assetId);
    }

    /**
     * Sets how many years the data an asset protects must stay secret (null clears it), then recomputes its readiness.
     * Returns false when the tenant has no such active asset.
     */
    @Transactional
    public boolean setDataSecrecyYears(Tenant tenant, UUID assetId, Integer years) {
        if (years != null && (years < 0 || years > 100)) {
            throw new IllegalArgumentException("dataSecrecyYears must be between 0 and 100.");
        }
        int updated = jdbc.update("update assets set data_secrecy_years = ? where tenant_id = ? and id = ? and state = 'ACTIVE'",
                years, tenant.getId(), assetId);
        if (updated == 0) return false;
        recompute(tenant, assetId);
        return true;
    }

    private Readiness recompute(Tenant tenant, UUID assetId, PqcPolicyProfileService.Selection selection,
                                List<CryptoLibraryCatalogService.Entry> catalog, List<CryptoLibraryCatalogService.Override> overrides,
                                CbomPolicySnapshotService.Snapshot used) {
        Evidence evidence = gather(tenant, assetId, catalog, overrides, selection.profileId());
        Readiness readiness = decide(evidence, selection.effective(), selection.maxEvidenceAgeDays(), Instant.now());
        write(tenant, assetId, evidence, readiness, selection, used);
        return readiness;
    }

    /**
     * The readiness one application would have under each profile, from the same evidence and decision as its stored
     * result. Reads only: nothing is saved and the tenant's own profile is not changed.
     */
    Map<String, Readiness> assess(Tenant tenant, UUID assetId, List<PqcPolicyProfileService.Profile> against, int maxEvidenceAgeDays,
                                  List<CryptoLibraryCatalogService.Entry> catalog, List<CryptoLibraryCatalogService.Override> overrides) {
        Map<String, Readiness> results = new LinkedHashMap<>();
        Evidence evidence = null;
        for (PqcPolicyProfileService.Profile profile : against) {
            if (evidence == null) evidence = gather(tenant, assetId, catalog, overrides, profile.id());
            else if (!evidence.sourceBomIds().isEmpty()) {
                // Only the algorithm review depends on the profile.
                evidence = evidence.with(reviewAlgorithms(tenant, evidence.sourceBomIds().toArray(new UUID[0]), profile.id()));
            }
            results.put(profile.id(), decide(evidence, profile, maxEvidenceAgeDays, Instant.now()));
        }
        return results;
    }

    Evidence gather(Tenant tenant, UUID assetId, List<CryptoLibraryCatalogService.Entry> catalog,
                    List<CryptoLibraryCatalogService.Override> overrides, String profileId) {
        List<UUID> boms = new ArrayList<>();
        Instant[] newest = {null};
        jdbc.query("""
                select id, ingested_at from bom_ingestion_records
                 where tenant_id = ? and asset_id = ? and bom_type = 'CBOM' and status = 'ACTIVE'
                """, rs -> {
            boms.add(rs.getObject(1, UUID.class));
            Timestamp at = rs.getTimestamp(2);
            if (at != null && (newest[0] == null || at.toInstant().isAfter(newest[0]))) newest[0] = at.toInstant();
        }, tenant.getId(), assetId);

        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts = new EnumMap<>(CbomCryptoFunctionClass.class);
        boolean[] sensitive = {false};
        Set<String> cbomLibraryKeys = new HashSet<>();
        Map<String, CryptoLibraryCatalogService.Assessment> declaredLibraries = new LinkedHashMap<>();
        var usageReviews = new CbomLibraryUsageReviewService(jdbc, mapper, libraries).standing(tenant, assetId);
        LocalDate[] deadline = {null};
        int capabilityOnly = 0;
        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> notUsed = new EnumMap<>(CbomCryptoFunctionClass.class);
        int preStandard = 0;
        List<String> unknownNames = List.of();
        AlgorithmReview algorithms = AlgorithmReview.NONE;
        if (!boms.isEmpty()) {
            UUID[] ids = boms.toArray(new UUID[0]);
            jdbc.query("""
                    select coalesce(crypto_function_class, 'OTHER'), quantum_class, count(*),
                           bool_or(lower(coalesce(sensitivity, '')) = any (?))
                      from cbom_components
                     where tenant_id = ? and active and source_bom_id = any (?) and quantum_class is not null and asset_type <> 'LIBRARY'
                     group by 1, 2
                    """, rs -> {
                counts.computeIfAbsent(CbomCryptoFunctionClass.valueOf(rs.getString(1)), key -> new EnumMap<>(CbomQuantumClass.class))
                        .put(CbomQuantumClass.valueOf(rs.getString(2)), rs.getInt(3));
                sensitive[0] |= rs.getBoolean(4);
            }, HIGH_SENSITIVITY.toArray(new String[0]), tenant.getId(), ids);
            Integer unused = jdbc.queryForObject("""
                    select count(*) from cbom_components c
                     where c.tenant_id = ? and c.active and c.source_bom_id = any (?) and c.quantum_class is not null
                       and c.asset_type <> 'LIBRARY'
                       and exists (select 1 from cbom_relationships r where r.tenant_id = c.tenant_id
                            and r.source_bom_id = c.source_bom_id and r.target_type = 'COMPONENT' and r.target_id = c.id
                            and r.relationship_type = ?)
                    """, Integer.class, tenant.getId(), ids, CbomRelationshipExtractor.LIBRARY_CAPABILITY);
            capabilityOnly = unused == null ? 0 : unused;
            jdbc.query("""
                    select coalesce(c.crypto_function_class, 'OTHER'), c.quantum_class, count(*) from cbom_components c
                     where c.tenant_id = ? and c.active and c.source_bom_id = any (?) and c.quantum_class is not null
                       and c.asset_type <> 'LIBRARY' and exists (select 1 from cbom_relationships r where r.tenant_id = c.tenant_id
                            and r.source_bom_id = c.source_bom_id and r.target_type = 'COMPONENT' and r.target_id = c.id
                            and r.relationship_type in (?, ?))
                     group by 1, 2
                    """, rs -> {
                notUsed.computeIfAbsent(CbomCryptoFunctionClass.valueOf(rs.getString(1)), key -> new EnumMap<>(CbomQuantumClass.class))
                        .put(CbomQuantumClass.valueOf(rs.getString(2)), rs.getInt(3));
            }, tenant.getId(), ids, CbomRelationshipExtractor.LIBRARY_CAPABILITY, CbomRelationshipExtractor.HYBRID_PART);
            Integer drafts = jdbc.queryForObject("""
                    select count(*) from cbom_components c
                     where c.tenant_id = ? and c.active and c.source_bom_id = any (?) and c.asset_type = 'ALGORITHM'
                       and c.quantum_class in ('PQC', 'HYBRID') and lower(c.name) ~ ?
                       and not exists (select 1 from cbom_relationships r where r.tenant_id = c.tenant_id
                            and r.source_bom_id = c.source_bom_id and r.target_type = 'COMPONENT' and r.target_id = c.id
                            and r.relationship_type = ?)
                    """, Integer.class, tenant.getId(), ids, PRE_STANDARD_NAMES, CbomRelationshipExtractor.LIBRARY_CAPABILITY);
            preStandard = drafts == null ? 0 : drafts;
            unknownNames = jdbc.queryForList("""
                    select distinct name from cbom_components
                     where tenant_id = ? and active and source_bom_id = any (?) and quantum_class = 'UNKNOWN' and asset_type <> 'LIBRARY'
                     order by name
                    """, String.class, tenant.getId(), ids);
            algorithms = reviewAlgorithms(tenant, ids, profileId);
            // A protocol's own class answers its key exchange; what it declares about signatures is counted as signatures.
            algorithms.authentication().forEach((quantumClass, number) -> counts
                    .computeIfAbsent(CbomCryptoFunctionClass.SIGNATURE, key -> new EnumMap<>(CbomQuantumClass.class))
                    .merge(quantumClass, number, Integer::sum));
            if (!algorithms.unknownAuthentication().isEmpty()) {
                Set<String> names = new LinkedHashSet<>(unknownNames);
                names.addAll(algorithms.unknownAuthentication());
                unknownNames = List.copyOf(names);
            }
            Map<UUID, List<CryptoLibraryCatalogService.Use>> libraryUses = libraryUses(tenant, ids);
            jdbc.query("""
                    select library_purl, name, library_version, id from cbom_components
                     where tenant_id = ? and active and source_bom_id = any (?) and asset_type = 'LIBRARY'
                    """, rs -> {
                String purl = rs.getString(1), name = rs.getString(2), version = rs.getString(3);
                if (CryptoLibraryCatalogService.excludedByOverride(purl, name, overrides)) return;
                var assessment = CryptoLibraryCatalogService.assess(purl, name, version, catalog, overrides)
                        .orElseGet(() -> unassessed(purl, name, version,
                                "No catalog assessment or tenant override is available for this declared cryptographic library."));
                String assessedKey = assessment.libraryKey();
                if (catalog.stream().anyMatch(entry -> entry.libraryKey().equals(assessedKey)
                        && entry.assessmentScope() == CryptoLibraryCatalogService.AssessmentScope.CONTEXT_REQUIRED)) {
                    UUID id = rs.getObject(4, UUID.class);
                    assessment = CbomLibraryUsageReviewService.apply(assessment, usageReviews.current().get(id));
                    assessment = CbomLibraryUsageReviewService.markForRenewal(assessment, usageReviews.renew().get(id));
                }
                assessment = CryptoLibraryCatalogService.forUse(assessment, libraryUses.getOrDefault(rs.getObject(4, UUID.class), List.of()), catalog);
                cbomLibraryKeys.add(key(assessment));
                declaredLibraries.merge(key(assessment) + "@" + assessment.version(), assessment, CbomLibraryUsageReviewService::combineSources);
            }, tenant.getId(), ids);
            jdbc.query("""
                    select min(r.due_date) from cbom_risk_findings r join cbom_components c on c.id = r.cbom_component_id
                     where c.tenant_id = ? and c.active and c.source_bom_id = any (?) and r.status = 'OPEN'
                    """, rs -> {
                java.sql.Date due = rs.getDate(1);
                if (due != null) deadline[0] = due.toLocalDate();
            }, tenant.getId(), ids);
        }
        List<CryptoLibraryCatalogService.Assessment> sbom = new ArrayList<>();
        Map<String, CryptoLibraryCatalogService.Assessment> unassessed = new LinkedHashMap<>();
        Set<String> seen = new HashSet<>();
        jdbc.query("""
                select purl, package_name, version from inventory_components
                 where tenant_id = ? and asset_id = ? and component_status = 'ACTIVE'
                """, rs -> {
            String purl = rs.getString(1), name = rs.getString(2), version = rs.getString(3);
            var assessed = CryptoLibraryCatalogService.assess(purl, name, version, catalog, overrides);
            if (assessed.isPresent()) {
                assessed.filter(assessment -> seen.add(key(assessment) + "@" + assessment.version())).ifPresent(sbom::add);
            } else if (!CryptoLibraryCatalogService.excludedByOverride(purl, name, overrides)
                    && CryptoLibraryNames.looksCryptographic(purl, name)) {
                var library = unassessed(purl, name, version, "The SBOM lists this package, whose name indicates cryptography,"
                        + " but no catalog assessment or tenant override is available for it.");
                unassessed.putIfAbsent(key(library) + "@" + library.version(), library);
            }
        }, tenant.getId(), assetId);
        Integer secrecy = jdbc.query("select data_secrecy_years from assets where tenant_id = ? and id = ?",
                rs -> rs.next() ? (Integer) rs.getObject(1) : null, tenant.getId(), assetId);
        return new Evidence(List.copyOf(boms), newest[0], counts, sensitive[0], secrecy, List.copyOf(sbom),
                Set.copyOf(cbomLibraryKeys), deadline[0], List.copyOf(declaredLibraries.values()), List.copyOf(unassessed.values()),
                capabilityOnly, notUsed, preStandard, unknownNames, algorithms);
    }

    /** Per library component, the public-key algorithms the CBOM says it provides and the application uses. */
    private Map<UUID, List<CryptoLibraryCatalogService.Use>> libraryUses(Tenant tenant, UUID[] boms) {
        Map<UUID, List<CryptoLibraryCatalogService.Use>> uses = new LinkedHashMap<>();
        jdbc.query("""
                select p.source_id, c.crypto_function_class, c.name from cbom_relationships p
                  join cbom_components c on c.id = p.target_id and c.tenant_id = p.tenant_id and c.source_bom_id = p.source_bom_id
                 where p.tenant_id = ? and p.source_bom_id = any (?) and p.relationship_type = ? and p.source_type = 'COMPONENT'
                   and p.target_type = 'COMPONENT' and c.active and c.asset_type = 'ALGORITHM'
                   and (c.crypto_function_class in ('KEY_ESTABLISHMENT', 'SIGNATURE')
                        or c.crypto_function_class = 'ENCRYPTION' and c.quantum_class in ('QUANTUM_VULNERABLE', 'HYBRID', 'PQC'))
                   and not exists (select 1 from cbom_relationships r where r.tenant_id = c.tenant_id
                        and r.source_bom_id = c.source_bom_id and r.target_type = 'COMPONENT' and r.target_id = c.id
                        and r.relationship_type in (?, ?))
                 order by c.name, c.id
                """, rs -> {
            uses.computeIfAbsent(rs.getObject(1, UUID.class), key -> new ArrayList<>())
                    .add(new CryptoLibraryCatalogService.Use(CbomCryptoFunctionClass.valueOf(rs.getString(2)), rs.getString(3)));
        }, tenant.getId(), boms, CbomRelationshipExtractor.PROVIDES, CbomRelationshipExtractor.LIBRARY_CAPABILITY,
                CbomRelationshipExtractor.HYBRID_PART);
        return uses;
    }

    /**
     * Resolves the algorithms the application uses once more, for what their stored class does not say. What a library
     * merely offers and the halves of a hybrid are not uses. A protocol is read through its cipher-suite key exchange;
     * the algorithms it references are components of their own.
     */
    private AlgorithmReview reviewAlgorithms(Tenant tenant, UUID[] boms, String profileId) {
        CbomRulePackageRegistry.RulePackage rules = (rulePackages == null ? CbomRiskEngine.baseline() : rulePackages.context(tenant)).rulePackage();
        List<CbomComponent> used = jdbc.query("""
                select c.name, c.oid, c.algorithm_family, c.parameter_set_identifier, c.asset_type, c.cipher_suites from cbom_components c
                 where c.tenant_id = ? and c.active and c.source_bom_id = any (?) and c.asset_type in ('ALGORITHM', 'PROTOCOL')
                   and c.quantum_class in ('PQC', 'HYBRID', 'UNKNOWN')
                   and not exists (select 1 from cbom_relationships r where r.tenant_id = c.tenant_id
                        and r.source_bom_id = c.source_bom_id and r.target_type = 'COMPONENT' and r.target_id = c.id
                        and r.relationship_type in (?, ?))
                 order by c.name, c.id
                """, (rs, row) -> {
            CbomComponent component = new CbomComponent();
            component.setName(rs.getString(1));
            component.setOid(rs.getString(2));
            component.setAlgorithmFamily(rs.getString(3));
            component.setParameterSetIdentifier(rs.getString(4));
            component.setAssetType(CbomAssetType.valueOf(rs.getString(5)));
            component.setCipherSuites(rs.getString(6));
            return component;
        }, tenant.getId(), boms, CbomRelationshipExtractor.LIBRARY_CAPABILITY, CbomRelationshipExtractor.HYBRID_PART);
        AlgorithmReview review = review(used, rules.identity(), rules.eligibility(), profileId);
        return rules.identity().protocolDetails() ? withProtocols(tenant, boms, review, rules, profileId) : review;
    }

    /** Adds the declared protocol options: their eligibility, their signatures and the details that were never stored. */
    private AlgorithmReview withProtocols(Tenant tenant, UUID[] boms, AlgorithmReview review,
                                          CbomRulePackageRegistry.RulePackage rules, String profileId) {
        List<String> notCaptured = new ArrayList<>();
        List<CbomComponent> protocols = jdbc.query("""
                select c.name, c.cipher_suites, c.ikev2_transform_types, c.component_type,
                       b.cbom_extractor_version is null and (b.format_version = '1.7' or lower(coalesce(c.component_type, '')) in ('ike', 'ipsec'))
                  from cbom_components c join bom_ingestion_records b on b.id = c.source_bom_id and b.tenant_id = c.tenant_id
                 where c.tenant_id = ? and c.active and c.source_bom_id = any (?) and c.asset_type = 'PROTOCOL'
                   and not exists (select 1 from cbom_relationships r where r.tenant_id = c.tenant_id
                        and r.source_bom_id = c.source_bom_id and r.target_type = 'COMPONENT' and r.target_id = c.id
                        and r.relationship_type = ?)
                 order by c.name, c.id
                """, (rs, row) -> {
            CbomComponent protocol = new CbomComponent();
            protocol.setAssetType(CbomAssetType.PROTOCOL);
            protocol.setName(rs.getString(1));
            protocol.setCipherSuites(rs.getString(2));
            protocol.setIkev2TransformTypes(rs.getString(3));
            protocol.setComponentType(rs.getString(4));
            if (rs.getBoolean(5)) notCaptured.add(protocol.getName());
            return protocol;
        }, tenant.getId(), boms, CbomRelationshipExtractor.LIBRARY_CAPABILITY);
        return reviewProtocols(protocols, notCaptured, review, rules.identity(), rules.eligibility(), profileId);
    }

    static AlgorithmReview reviewProtocols(List<CbomComponent> protocols, List<String> notCaptured, AlgorithmReview review,
                                           CbomAlgorithmIdentity table, CbomPqcEligibility eligibility, String profileId) {
        Set<String> excluded = new LinkedHashSet<>(review.excluded()), gaps = new LinkedHashSet<>(review.gaps());
        Set<String> unknown = new LinkedHashSet<>();
        Map<CbomQuantumClass, Integer> authentication = new EnumMap<>(CbomQuantumClass.class);
        for (CbomComponent protocol : protocols) {
            List<CbomProtocolDetails.Option> signatures = CbomProtocolDetails.authentications(protocol, table);
            List<CbomProtocolDetails.Option> options = new ArrayList<>(CbomProtocolDetails.keyExchanges(protocol, table));
            options.addAll(signatures);
            for (CbomProtocolDetails.Option option : options) {
                CbomAlgorithmIdentity.Identity identity = option.result().identity();
                if (identity == null || identity.family().contains("pre-standard")
                        || option.quantumClass() != CbomQuantumClass.PQC && option.quantumClass() != CbomQuantumClass.HYBRID) continue;
                CbomPqcEligibility.Decision decision = eligibility.decide(profileId, identity);
                String text = protocol.getName() + " offers " + option.name() + ": " + decision.reason();
                if (decision.verdict() == CbomPqcEligibility.Verdict.EXCLUDED) excluded.add(text);
                else if (decision.verdict() == CbomPqcEligibility.Verdict.GAP) gaps.add(text);
            }
            // Each protocol counts once per class it allows, so a classical scheme beside ML-DSA reads as a transition.
            signatures.stream().map(CbomProtocolDetails.Option::quantumClass).distinct()
                    .forEach(quantumClass -> authentication.merge(quantumClass, 1, Integer::sum));
            signatures.stream().filter(option -> option.quantumClass() == CbomQuantumClass.UNKNOWN)
                    .forEach(option -> unknown.add(protocol.getName() + " " + option.name()));
        }
        return new AlgorithmReview(List.copyOf(excluded), List.copyOf(gaps), review.conflicts(), authentication, List.copyOf(unknown), notCaptured);
    }

    static AlgorithmReview review(List<CbomComponent> used, CbomAlgorithmIdentity table, CbomPqcEligibility eligibility, String profileId) {
        Set<String> excluded = new LinkedHashSet<>(), gaps = new LinkedHashSet<>(), conflicts = new LinkedHashSet<>();
        for (CbomComponent component : used) {
            List<CbomAlgorithmIdentity.Identity> identities = new ArrayList<>();
            if (component.getAssetType() == CbomAssetType.PROTOCOL) {
                CbomQuantumClassifier.suiteKeyExchanges(component.getCipherSuites())
                        .forEach(name -> table.resolveName(name).ifPresent(identities::add));
            } else {
                table.conflict(component).ifPresent(conflict -> conflicts.add(component.getName() + ": " + conflict));
                table.resolve(component).ifPresent(identities::add);
            }
            for (CbomAlgorithmIdentity.Identity identity : identities) {
                // Drafts such as Kyber have a blocker of their own.
                if (identity.family().contains("pre-standard")) continue;
                CbomPqcEligibility.Decision decision = eligibility.decide(profileId, identity);
                String text = component.getName() + ": " + decision.reason();
                if (decision.verdict() == CbomPqcEligibility.Verdict.EXCLUDED) excluded.add(text);
                else if (decision.verdict() == CbomPqcEligibility.Verdict.GAP) gaps.add(text);
            }
        }
        return new AlgorithmReview(List.copyOf(excluded), List.copyOf(gaps), List.copyOf(conflicts));
    }

    /** The pure decision over gathered evidence. */
    static Readiness decide(Evidence evidence, PqcPolicyProfileService.Profile profile, int maxEvidenceAgeDays, Instant now) {
        List<Blocker> blockers = new ArrayList<>();
        Map<String, CryptoLibraryCatalogService.Assessment> mergedLibraries = new LinkedHashMap<>();
        for (var library : evidence.sbomLibraries()) mergedLibraries.putIfAbsent(key(library) + "@" + library.version(), library);
        for (var library : evidence.cbomLibraries()) {
            String libraryKey = key(library) + "@" + library.version();
            var previous = mergedLibraries.get(libraryKey);
            // The CBOM says what the library is used for; the SBOM only that it is there.
            if (previous == null || !library.usedFor().isEmpty() || (previous.status() == CryptoLibraryCatalogService.LibraryStatus.UNKNOWN
                    && library.status() == CryptoLibraryCatalogService.LibraryStatus.USAGE_ASSESSED)) mergedLibraries.put(libraryKey, library);
        }
        for (var library : evidence.unassessedSbomLibraries()) mergedLibraries.putIfAbsent(key(library) + "@" + library.version(), library);
        List<CryptoLibraryCatalogService.Assessment> allLibraries = List.copyOf(mergedLibraries.values());
        CryptoLibraryCatalogService.LibraryStatus libraryStatus = libraryStatus(allLibraries);
        for (CryptoLibraryCatalogService.Assessment library : allLibraries) {
            if (library.status() == CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED) {
                blockers.add(new Blocker("LIBRARY_UPGRADE_NEEDED", library.reason()));
            } else if (library.status() == CryptoLibraryCatalogService.LibraryStatus.UNKNOWN) {
                blockers.add(new Blocker("UNASSESSED_CRYPTO_LIBRARY", library.library() + ": " + library.reason()));
            }
        }
        String libraryName = allLibraries.isEmpty() ? "NONE" : libraryStatus.name();
        if (evidence.sourceBomIds().isEmpty()) {
            String reason = evidence.sbomLibraries().isEmpty() && evidence.unassessedSbomLibraries().isEmpty() ? "NO_CBOM" : "CRYPTO_LIBRARIES_WITHOUT_CBOM";
            return new Readiness(State.NO_CRYPTO_EVIDENCE, reason, Map.of(), 0, 0, 0, false, 0, 0, null, 0, null,
                    List.copyOf(blockers), libraryStatus, libraryName, allLibraries);
        }
        int ke = count(evidence, CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE)
                + count(evidence, CbomCryptoFunctionClass.ENCRYPTION, CbomQuantumClass.QUANTUM_VULNERABLE);
        int signature = count(evidence, CbomCryptoFunctionClass.SIGNATURE, CbomQuantumClass.QUANTUM_VULNERABLE);
        int weak = 0, decided = 0, total = 0;
        for (CbomCryptoFunctionClass function : evidence.counts().keySet()) {
            Map<CbomQuantumClass, Integer> byClass = evidence.counts().get(function);
            for (Map.Entry<CbomQuantumClass, Integer> entry : byClass.entrySet()) {
                total += entry.getValue();
                if (entry.getKey() != CbomQuantumClass.UNKNOWN) decided += entry.getValue();
            }
            weak += count(evidence, function, CbomQuantumClass.CLASSICALLY_WEAK);
        }
        int otherVulnerable = 0;
        for (CbomCryptoFunctionClass function : List.of(CbomCryptoFunctionClass.HASH_MAC, CbomCryptoFunctionClass.OTHER)) {
            otherVulnerable += count(evidence, function, CbomQuantumClass.QUANTUM_VULNERABLE);
        }
        boolean keAlternative = alternative(evidence, CbomCryptoFunctionClass.KEY_ESTABLISHMENT)
                || alternative(evidence, CbomCryptoFunctionClass.ENCRYPTION);
        boolean signatureAlternative = alternative(evidence, CbomCryptoFunctionClass.SIGNATURE);
        if (ke > 0) blockers.add(new Blocker("VULNERABLE_KEY_ESTABLISHMENT", ke + " quantum-vulnerable key-establishment "
                + assets(ke) + alternativeText(keAlternative)));
        if (signature > 0) blockers.add(new Blocker("VULNERABLE_SIGNATURE", signature + " quantum-vulnerable signature "
                + assets(signature) + alternativeText(signatureAlternative)));
        libraryGap(allLibraries, false, ke > 0 || keAlternative, ke > 0).ifPresent(blockers::add);
        libraryGap(allLibraries, true, signature > 0 || signatureAlternative, signature > 0).ifPresent(blockers::add);
        if (weak > 0) blockers.add(new Blocker("WEAK_ALGORITHM", weak + " classically weak " + assets(weak) + " to replace now."));

        State state;
        if ((ke > 0 && !keAlternative) || (signature > 0 && !signatureAlternative)) state = State.QUANTUM_VULNERABLE;
        else if (weak > 0 && ke == 0 && signature == 0 && otherVulnerable == 0) state = State.CLASSICALLY_WEAK;
        else if (weak > 0) state = State.QUANTUM_VULNERABLE;
        else if (ke > 0 || signature > 0 || otherVulnerable > 0) state = State.IN_TRANSITION;
        else state = State.PQC_READY;

        long assessedDeclaredLibraries = evidence.cbomLibraries().stream()
                .filter(library -> library.status() != CryptoLibraryCatalogService.LibraryStatus.UNKNOWN).count();
        int evidenceTotal = total + evidence.cbomLibraries().size();
        int completeness = evidenceTotal == 0 ? 0 : Math.round(100f * (decided + assessedDeclaredLibraries) / evidenceTotal);
        if (total == 0) {
            blockers.add(new Blocker("EMPTY_CRYPTO_EVIDENCE", "The active CBOM contains no classified cryptographic assets; readiness cannot be confirmed."));
        } else if (decided < total) {
            blockers.add(new Blocker("UNKNOWN_CRYPTO_CLASSIFICATIONS", (total - decided)
                    + " of " + total + " cryptographic assets have unknown classifications" + (evidence.unknownNames().isEmpty() ? ""
                    : " (" + names(evidence.unknownNames()) + ")") + "; readiness cannot be confirmed."));
        }
        for (String conflict : evidence.algorithms().conflicts()) blockers.add(new Blocker("CONFLICTING_ALGORITHM_EVIDENCE", conflict + "."));
        for (String gap : evidence.algorithms().gaps()) blockers.add(new Blocker("ALGORITHM_ELIGIBILITY_UNKNOWN", gap + "."));
        if (!evidence.algorithms().detailsNotCaptured().isEmpty()) {
            blockers.add(new Blocker("PROTOCOL_DETAILS_NOT_CAPTURED", "TLS groups, signature schemes or IKE transforms the CBOM may declare for "
                    + names(evidence.algorithms().detailsNotCaptured()) + " were not stored when it was ingested. Re-read the original file to add them."));
        }
        if (total > 0 && evidence.capabilityOnlyAssets() >= total) {
            blockers.add(new Blocker("CAPABILITY_ONLY_EVIDENCE", "The CBOM lists only algorithms its libraries can provide; "
                    + "it does not show which of them the application uses."));
        }
        Integer freshnessDays = evidence.newestCbomAt() == null ? null
                : (int) Math.max(0, ChronoUnit.DAYS.between(evidence.newestCbomAt(), now));
        if (freshnessDays == null) {
            blockers.add(new Blocker("EVIDENCE_AGE_UNKNOWN", "The CBOM evidence timestamp is missing; freshness cannot be confirmed."));
        }
        double freshness = freshnessDays == null ? 0 : freshnessDays <= maxEvidenceAgeDays ? 1
                : Math.max(0, 1 - (double) (freshnessDays - maxEvidenceAgeDays) / maxEvidenceAgeDays);
        if (freshnessDays != null && freshnessDays > maxEvidenceAgeDays) {
            blockers.add(new Blocker("STALE_EVIDENCE", "The newest CBOM is " + freshnessDays + " days old; evidence older than "
                    + maxEvidenceAgeDays + " days is stale."));
        }
        long sbomCryptoLibraries = evidence.sbomLibraries().stream().map(CbomApplicationReadinessService::key).distinct().count();
        long explained = evidence.sbomLibraries().stream().map(CbomApplicationReadinessService::key).distinct()
                .filter(evidence.cbomLibraryKeys()::contains).count();
        int coverage = sbomCryptoLibraries == 0 ? 100 : Math.round(100f * explained / sbomCryptoLibraries);
        if (explained < sbomCryptoLibraries) {
            String missing = names(evidence.sbomLibraries().stream().filter(library -> !evidence.cbomLibraryKeys().contains(key(library)))
                    .map(CryptoLibraryCatalogService.Assessment::library).distinct().toList());
            blockers.add(evidence.cbomLibraryKeys().isEmpty()
                    ? new Blocker("LIBRARY_COVERAGE_UNKNOWN", "The CBOM names no cryptographic library, so it cannot be checked against those in the SBOM: "
                            + missing + ".")
                    : new Blocker("INCOMPLETE_LIBRARY_COVERAGE", "The CBOM does not cover all cryptographic libraries declared in the SBOM. Missing: "
                            + missing + "."));
        }
        if (state == State.PQC_READY && !blockers.isEmpty()) state = State.INSUFFICIENT_EVIDENCE;
        if (evidence.preStandardAssets() > 0) {
            blockers.add(new Blocker("PRE_STANDARD_PQC", evidence.preStandardAssets() + " post-quantum " + assets(evidence.preStandardAssets())
                    + " from before the final NIST standards (Kyber, Dilithium or SPHINCS+) to move to ML-KEM, ML-DSA or SLH-DSA."));
            if (state == State.PQC_READY) state = State.IN_TRANSITION;
        }
        for (String algorithm : evidence.algorithms().excluded()) blockers.add(new Blocker("ALGORITHM_NOT_ACCEPTED", algorithm + "."));
        if (state == State.PQC_READY && !evidence.algorithms().excluded().isEmpty()) state = State.IN_TRANSITION;
        int confidence = (int) Math.round(0.5 * completeness + 30 * freshness + 0.2 * coverage);
        boolean hndl = ke > 0 && (evidence.sensitiveMaterial()
                || (evidence.dataSecrecyYears() != null && evidence.dataSecrecyYears() >= profile.hndlSecrecyYears()));
        return new Readiness(state, null, evidence.counts(), ke, signature, weak, hndl, Math.min(100, confidence), completeness,
                freshnessDays, coverage, evidence.nextDeadline(), List.copyOf(blockers), libraryStatus, libraryName,
                allLibraries);
    }

    /**
     * A function the application uses that none of its otherwise ready libraries is known to support. A library the
     * CBOM ties to this function has already been judged for it in its own status. Support the catalog has no answer on
     * holds back an application that would otherwise be ready, but adds nothing where the function is already vulnerable.
     */
    private static java.util.Optional<Blocker> libraryGap(List<CryptoLibraryCatalogService.Assessment> libraries, boolean signing, boolean used,
                                                          boolean vulnerable) {
        if (!used) return java.util.Optional.empty();
        List<String> reasons = new ArrayList<>();
        for (CryptoLibraryCatalogService.Assessment library : libraries) {
            var function = signing ? library.signature() : library.keyEstablishment();
            if (function == null) continue;
            if (function.status() == CryptoLibraryCatalogService.LibraryStatus.OK) return java.util.Optional.empty();
            if (vulnerable && function.status() == CryptoLibraryCatalogService.LibraryStatus.UNKNOWN) continue;
            if (library.status() == CryptoLibraryCatalogService.LibraryStatus.OK && !library.usedFor().contains(signing ? "SIGNATURE" : "KEY_ESTABLISHMENT")) reasons.add(function.reason());
        }
        return reasons.isEmpty() ? java.util.Optional.empty() : java.util.Optional.of(new Blocker("LIBRARY_FUNCTION_NOT_SUPPORTED",
                "The application uses " + (signing ? "signatures" : "key exchange") + ", but none of its libraries is known to support it with "
                        + "post-quantum algorithms. " + String.join(" ", reasons.subList(0, Math.min(NAMES_SHOWN, reasons.size())))));
    }

    private void write(Tenant tenant, UUID assetId, Evidence evidence, Readiness readiness,
                       PqcPolicyProfileService.Selection selection, CbomPolicySnapshotService.Snapshot used) {
        jdbc.update("""
                insert into cbom_application_readiness (tenant_id, asset_id, state, no_evidence_reason, function_counts,
                    vulnerable_key_establishment, vulnerable_signature, weak_algorithms, hndl_exposed, confidence, completeness,
                    freshness_days, coverage, next_deadline, blocker_count, blockers, library_status, libraries, source_bom_ids,
                    newest_cbom_at, profile_id, profile_version, rule_package_version, library_catalog_version, policy_inputs, computed_at)
                values (?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?::jsonb, ?, ?, ?, ?, ?, ?, ?::jsonb, now())
                on conflict (tenant_id, asset_id) do update set state = excluded.state,
                    no_evidence_reason = excluded.no_evidence_reason, function_counts = excluded.function_counts,
                    vulnerable_key_establishment = excluded.vulnerable_key_establishment,
                    vulnerable_signature = excluded.vulnerable_signature, weak_algorithms = excluded.weak_algorithms,
                    hndl_exposed = excluded.hndl_exposed, confidence = excluded.confidence, completeness = excluded.completeness,
                    freshness_days = excluded.freshness_days, coverage = excluded.coverage, next_deadline = excluded.next_deadline,
                    blocker_count = excluded.blocker_count, blockers = excluded.blockers, library_status = excluded.library_status,
                    libraries = excluded.libraries, source_bom_ids = excluded.source_bom_ids, newest_cbom_at = excluded.newest_cbom_at,
                    profile_id = excluded.profile_id, profile_version = excluded.profile_version,
                    rule_package_version = excluded.rule_package_version, library_catalog_version = excluded.library_catalog_version,
                    policy_inputs = excluded.policy_inputs, computed_at = excluded.computed_at
                """, tenant.getId(), assetId, readiness.state().name(), readiness.noEvidenceReason(), json(countsJson(readiness.counts(), evidence.notUsed())),
                readiness.vulnerableKeyEstablishment(), readiness.vulnerableSignature(), readiness.weakAlgorithms(),
                readiness.hndlExposed(), readiness.confidence(), readiness.completeness(), readiness.freshnessDays(),
                readiness.coverage(), readiness.nextDeadline() == null ? null : java.sql.Date.valueOf(readiness.nextDeadline()),
                readiness.blockers().size(), json(readiness.blockers()), readiness.libraryStatusName(), json(readiness.libraries()),
                evidence.sourceBomIds().toArray(new UUID[0]),
                evidence.newestCbomAt() == null ? null : Timestamp.from(evidence.newestCbomAt()),
                selection.profileId(), selection.profileVersion(), used == null ? null : used.rulePackageVersion(),
                used == null ? null : used.libraryVersion(), used == null ? null : used.inputs());
    }

    /** Assets that are not a use of their own (a library's offer, a half of a hybrid) are reported as NOT_COUNTED, not under their class. */
    static Map<String, Map<String, Integer>> countsJson(Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                                                        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> notUsed) {
        Map<String, Map<String, Integer>> out = new LinkedHashMap<>();
        counts.forEach((function, byClass) -> {
            Map<String, Integer> row = new LinkedHashMap<>();
            int notCounted = 0;
            for (Map.Entry<CbomQuantumClass, Integer> entry : byClass.entrySet()) {
                int unused = entry.getKey() == CbomQuantumClass.UNKNOWN ? 0
                        : notUsed.getOrDefault(function, Map.of()).getOrDefault(entry.getKey(), 0);
                if (entry.getValue() > unused) row.put(entry.getKey().name(), entry.getValue() - unused);
                notCounted += unused;
            }
            if (notCounted > 0) row.put("NOT_COUNTED", notCounted);
            out.put(function.name(), row);
        });
        return out;
    }

    private static CryptoLibraryCatalogService.LibraryStatus libraryStatus(List<CryptoLibraryCatalogService.Assessment> libraries) {
        boolean unknown = false, usageAssessed = false;
        for (CryptoLibraryCatalogService.Assessment library : libraries) {
            if (library.status() == CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED) return CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED;
            unknown |= library.status() == CryptoLibraryCatalogService.LibraryStatus.UNKNOWN;
            usageAssessed |= library.status() == CryptoLibraryCatalogService.LibraryStatus.USAGE_ASSESSED;
        }
        // A source usage review is not a platform provider-capability attestation.
        return unknown || usageAssessed ? CryptoLibraryCatalogService.LibraryStatus.UNKNOWN : CryptoLibraryCatalogService.LibraryStatus.OK;
    }

    /** Assets the application uses: without those a library merely offers and the halves of a hybrid. */
    private static int count(Evidence evidence, CbomCryptoFunctionClass function, CbomQuantumClass quantumClass) {
        return evidence.counts().getOrDefault(function, Map.of()).getOrDefault(quantumClass, 0)
                - evidence.notUsed().getOrDefault(function, Map.of()).getOrDefault(quantumClass, 0);
    }

    /** The counts cover algorithms and the keys, certificates and protocols that take their class from them. */
    private static String assets(int count) {
        return count == 1 ? "asset" : "assets";
    }

    private static String alternativeText(boolean alternative) {
        return alternative ? "; post-quantum assets for the same purpose are also present." : " with no post-quantum alternative.";
    }

    private static String names(List<String> values) {
        return String.join(", ", values.subList(0, Math.min(NAMES_SHOWN, values.size())))
                + (values.size() > NAMES_SHOWN ? " and " + (values.size() - NAMES_SHOWN) + " more" : "");
    }

    private static boolean alternative(Evidence evidence, CbomCryptoFunctionClass function) {
        return count(evidence, function, CbomQuantumClass.HYBRID) > 0 || count(evidence, function, CbomQuantumClass.PQC) > 0;
    }

    private static CryptoLibraryCatalogService.Assessment unassessed(String purl, String name, String version, String reason) {
        return new CryptoLibraryCatalogService.Assessment(name, version, CryptoLibraryCatalogService.LibraryStatus.UNKNOWN, reason,
                null, CryptoLibraryCatalogService.Purl.parse(purl).map(CryptoLibraryCatalogService.Purl::name).orElse(null));
    }

    private static String key(CryptoLibraryCatalogService.Assessment assessment) {
        return assessment.libraryKey() != null ? assessment.libraryKey() : assessment.library().toLowerCase(Locale.ROOT);
    }

    private String json(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
