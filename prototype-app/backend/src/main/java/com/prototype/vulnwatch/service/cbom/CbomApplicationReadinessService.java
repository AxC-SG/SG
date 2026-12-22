package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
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
 *   <li>classically weak algorithms, or quantum-vulnerable key establishment or signatures with no hybrid or
 *       post-quantum alternative in that function: {@code QUANTUM_VULNERABLE};</li>
 *   <li>quantum-vulnerable algorithms whose functions already have an alternative: {@code IN_TRANSITION};</li>
 *   <li>otherwise {@code PQC_READY}.</li>
 * </ul>
 * Confidence weighs completeness (share of classified assets the classifier decided), freshness (newest CBOM
 * against the tenant's maximum evidence age) and coverage (SBOM crypto libraries the CBOM also declares).
 */
@Service
public class CbomApplicationReadinessService {

    public enum State { NO_CRYPTO_EVIDENCE, QUANTUM_VULNERABLE, IN_TRANSITION, PQC_READY }

    public static final int RECONCILE_BATCH = 500;
    private static final Set<String> HIGH_SENSITIVITY = Set.of("high", "critical", "confidential", "secret", "restricted", "top-secret");

    /** What the CBOMs of one application say, gathered before the pure decision. */
    public record Evidence(List<UUID> sourceBomIds, Instant newestCbomAt,
                           Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
                           boolean sensitiveMaterial, Integer dataSecrecyYears,
                           List<CryptoLibraryCatalogService.Assessment> sbomLibraries,
                           Set<String> cbomLibraryKeys, LocalDate nextDeadline) { }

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
        List<CryptoLibraryCatalogService.Entry> catalog = libraries.catalog();
        List<CryptoLibraryCatalogService.Override> overrides = libraries.overrides(tenant);
        return recompute(tenant, assetId, selection, catalog, overrides);
    }

    /**
     * Recomputes up to {@link #RECONCILE_BATCH} applications, oldest computation first: every active application
     * asset and every asset with an active CBOM. Returns how many were recomputed.
     */
    @Transactional
    public int recomputeAll(Tenant tenant) {
        PqcPolicyProfileService.Selection selection = profiles.selection(tenant);
        List<CryptoLibraryCatalogService.Entry> catalog = libraries.catalog();
        List<CryptoLibraryCatalogService.Override> overrides = libraries.overrides(tenant);
        List<UUID> assets = jdbc.queryForList("""
                select a.id from assets a
                  left join cbom_application_readiness r on r.asset_id = a.id and r.tenant_id = a.tenant_id
                 where a.tenant_id = ? and a.state = 'ACTIVE'
                   and (a.type = 'APPLICATION' or exists (select 1 from bom_ingestion_records b where b.asset_id = a.id
                        and b.tenant_id = a.tenant_id and b.bom_type = 'CBOM' and b.status = 'ACTIVE'))
                 order by r.computed_at nulls first, a.id
                 limit ?
                """, UUID.class, tenant.getId(), RECONCILE_BATCH);
        for (UUID asset : assets) recompute(tenant, asset, selection, catalog, overrides);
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
                                List<CryptoLibraryCatalogService.Entry> catalog, List<CryptoLibraryCatalogService.Override> overrides) {
        Evidence evidence = gather(tenant, assetId, catalog, overrides);
        Readiness readiness = decide(evidence, selection.effective(), selection.maxEvidenceAgeDays(), Instant.now());
        write(tenant, assetId, evidence, readiness, selection);
        return readiness;
    }

    Evidence gather(Tenant tenant, UUID assetId, List<CryptoLibraryCatalogService.Entry> catalog,
                    List<CryptoLibraryCatalogService.Override> overrides) {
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
        LocalDate[] deadline = {null};
        if (!boms.isEmpty()) {
            UUID[] ids = boms.toArray(new UUID[0]);
            jdbc.query("""
                    select coalesce(crypto_function_class, 'OTHER'), quantum_class, count(*),
                           bool_or(lower(coalesce(sensitivity, '')) = any (?))
                      from cbom_components
                     where tenant_id = ? and active and source_bom_id = any (?) and quantum_class is not null
                     group by 1, 2
                    """, rs -> {
                counts.computeIfAbsent(CbomCryptoFunctionClass.valueOf(rs.getString(1)), key -> new EnumMap<>(CbomQuantumClass.class))
                        .put(CbomQuantumClass.valueOf(rs.getString(2)), rs.getInt(3));
                sensitive[0] |= rs.getBoolean(4);
            }, HIGH_SENSITIVITY.toArray(new String[0]), tenant.getId(), ids);
            jdbc.query("""
                    select library_purl, name, library_version from cbom_components
                     where tenant_id = ? and active and source_bom_id = any (?) and asset_type = 'LIBRARY'
                    """, rs -> {
                CryptoLibraryCatalogService.assess(rs.getString(1), rs.getString(2), rs.getString(3), catalog, overrides)
                        .ifPresent(assessment -> cbomLibraryKeys.add(key(assessment)));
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
        Set<String> seen = new HashSet<>();
        jdbc.query("""
                select purl, package_name, version from inventory_components
                 where tenant_id = ? and asset_id = ? and component_status = 'ACTIVE'
                """, rs -> {
            CryptoLibraryCatalogService.assess(rs.getString(1), rs.getString(2), rs.getString(3), catalog, overrides)
                    .filter(assessment -> seen.add(key(assessment) + "@" + assessment.version()))
                    .ifPresent(sbom::add);
        }, tenant.getId(), assetId);
        Integer secrecy = jdbc.query("select data_secrecy_years from assets where tenant_id = ? and id = ?",
                rs -> rs.next() ? (Integer) rs.getObject(1) : null, tenant.getId(), assetId);
        return new Evidence(List.copyOf(boms), newest[0], counts, sensitive[0], secrecy, List.copyOf(sbom),
                Set.copyOf(cbomLibraryKeys), deadline[0]);
    }

    /** The pure decision over gathered evidence. */
    static Readiness decide(Evidence evidence, PqcPolicyProfileService.Profile profile, int maxEvidenceAgeDays, Instant now) {
        List<Blocker> blockers = new ArrayList<>();
        CryptoLibraryCatalogService.LibraryStatus libraryStatus = libraryStatus(evidence.sbomLibraries());
        for (CryptoLibraryCatalogService.Assessment library : evidence.sbomLibraries()) {
            if (library.status() == CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED) {
                blockers.add(new Blocker("LIBRARY_UPGRADE_NEEDED", library.reason()));
            } else if (library.status() == CryptoLibraryCatalogService.LibraryStatus.UNKNOWN) {
                blockers.add(new Blocker("LIBRARY_VERSION_UNKNOWN", library.reason()));
            }
        }
        String libraryName = evidence.sbomLibraries().isEmpty() ? "NONE" : libraryStatus.name();
        if (evidence.sourceBomIds().isEmpty()) {
            String reason = evidence.sbomLibraries().isEmpty() ? "NO_CBOM" : "CRYPTO_LIBRARIES_WITHOUT_CBOM";
            return new Readiness(State.NO_CRYPTO_EVIDENCE, reason, Map.of(), 0, 0, 0, false, 0, 0, null, 0, null,
                    List.copyOf(blockers), libraryStatus, libraryName, evidence.sbomLibraries());
        }
        int ke = count(evidence, CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE)
                + count(evidence, CbomCryptoFunctionClass.ENCRYPTION, CbomQuantumClass.QUANTUM_VULNERABLE);
        int signature = count(evidence, CbomCryptoFunctionClass.SIGNATURE, CbomQuantumClass.QUANTUM_VULNERABLE);
        int weak = 0, decided = 0, total = 0;
        for (Map<CbomQuantumClass, Integer> byClass : evidence.counts().values()) {
            for (Map.Entry<CbomQuantumClass, Integer> entry : byClass.entrySet()) {
                total += entry.getValue();
                if (entry.getKey() != CbomQuantumClass.UNKNOWN) decided += entry.getValue();
                if (entry.getKey() == CbomQuantumClass.CLASSICALLY_WEAK) weak += entry.getValue();
            }
        }
        int otherVulnerable = 0;
        for (CbomCryptoFunctionClass function : List.of(CbomCryptoFunctionClass.HASH_MAC, CbomCryptoFunctionClass.OTHER)) {
            otherVulnerable += count(evidence, function, CbomQuantumClass.QUANTUM_VULNERABLE);
        }
        boolean keAlternative = alternative(evidence, CbomCryptoFunctionClass.KEY_ESTABLISHMENT)
                || alternative(evidence, CbomCryptoFunctionClass.ENCRYPTION);
        boolean signatureAlternative = alternative(evidence, CbomCryptoFunctionClass.SIGNATURE);
        if (ke > 0) blockers.add(new Blocker("VULNERABLE_KEY_ESTABLISHMENT", ke + " quantum-vulnerable key-establishment "
                + (ke == 1 ? "algorithm" : "algorithms") + (keAlternative ? ", with a post-quantum alternative in place." : " with no post-quantum alternative.")));
        if (signature > 0) blockers.add(new Blocker("VULNERABLE_SIGNATURE", signature + " quantum-vulnerable signature "
                + (signature == 1 ? "algorithm" : "algorithms") + (signatureAlternative ? ", with a post-quantum alternative in place." : " with no post-quantum alternative.")));
        if (weak > 0) blockers.add(new Blocker("WEAK_ALGORITHM", weak + " classically weak " + (weak == 1 ? "algorithm" : "algorithms") + " to replace now."));

        State state;
        if (weak > 0 || (ke > 0 && !keAlternative) || (signature > 0 && !signatureAlternative)) state = State.QUANTUM_VULNERABLE;
        else if (ke > 0 || signature > 0 || otherVulnerable > 0) state = State.IN_TRANSITION;
        else state = State.PQC_READY;

        int completeness = total == 0 ? 0 : Math.round(100f * decided / total);
        Integer freshnessDays = evidence.newestCbomAt() == null ? null
                : (int) Math.max(0, ChronoUnit.DAYS.between(evidence.newestCbomAt(), now));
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
        int confidence = (int) Math.round(0.5 * completeness + 30 * freshness + 0.2 * coverage);
        boolean hndl = ke > 0 && (evidence.sensitiveMaterial()
                || (evidence.dataSecrecyYears() != null && evidence.dataSecrecyYears() >= profile.hndlSecrecyYears()));
        return new Readiness(state, null, evidence.counts(), ke, signature, weak, hndl, Math.min(100, confidence), completeness,
                freshnessDays, coverage, evidence.nextDeadline(), List.copyOf(blockers), libraryStatus, libraryName,
                evidence.sbomLibraries());
    }

    private void write(Tenant tenant, UUID assetId, Evidence evidence, Readiness readiness,
                       PqcPolicyProfileService.Selection selection) {
        jdbc.update("""
                insert into cbom_application_readiness (tenant_id, asset_id, state, no_evidence_reason, function_counts,
                    vulnerable_key_establishment, vulnerable_signature, weak_algorithms, hndl_exposed, confidence, completeness,
                    freshness_days, coverage, next_deadline, blocker_count, blockers, library_status, libraries, source_bom_ids,
                    newest_cbom_at, profile_id, profile_version, computed_at)
                values (?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?::jsonb, ?, ?, ?, ?, now())
                on conflict (tenant_id, asset_id) do update set state = excluded.state,
                    no_evidence_reason = excluded.no_evidence_reason, function_counts = excluded.function_counts,
                    vulnerable_key_establishment = excluded.vulnerable_key_establishment,
                    vulnerable_signature = excluded.vulnerable_signature, weak_algorithms = excluded.weak_algorithms,
                    hndl_exposed = excluded.hndl_exposed, confidence = excluded.confidence, completeness = excluded.completeness,
                    freshness_days = excluded.freshness_days, coverage = excluded.coverage, next_deadline = excluded.next_deadline,
                    blocker_count = excluded.blocker_count, blockers = excluded.blockers, library_status = excluded.library_status,
                    libraries = excluded.libraries, source_bom_ids = excluded.source_bom_ids, newest_cbom_at = excluded.newest_cbom_at,
                    profile_id = excluded.profile_id, profile_version = excluded.profile_version, computed_at = excluded.computed_at
                """, tenant.getId(), assetId, readiness.state().name(), readiness.noEvidenceReason(), json(countsJson(readiness.counts())),
                readiness.vulnerableKeyEstablishment(), readiness.vulnerableSignature(), readiness.weakAlgorithms(),
                readiness.hndlExposed(), readiness.confidence(), readiness.completeness(), readiness.freshnessDays(),
                readiness.coverage(), readiness.nextDeadline() == null ? null : java.sql.Date.valueOf(readiness.nextDeadline()),
                readiness.blockers().size(), json(readiness.blockers()), readiness.libraryStatusName(), json(readiness.libraries()),
                evidence.sourceBomIds().toArray(new UUID[0]),
                evidence.newestCbomAt() == null ? null : Timestamp.from(evidence.newestCbomAt()),
                selection.profileId(), selection.profileVersion());
    }

    private static Map<String, Map<String, Integer>> countsJson(Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts) {
        Map<String, Map<String, Integer>> out = new LinkedHashMap<>();
        counts.forEach((function, byClass) -> {
            Map<String, Integer> row = new LinkedHashMap<>();
            byClass.forEach((quantumClass, count) -> row.put(quantumClass.name(), count));
            out.put(function.name(), row);
        });
        return out;
    }

    private static CryptoLibraryCatalogService.LibraryStatus libraryStatus(List<CryptoLibraryCatalogService.Assessment> libraries) {
        boolean unknown = false;
        for (CryptoLibraryCatalogService.Assessment library : libraries) {
            if (library.status() == CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED) return CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED;
            unknown |= library.status() == CryptoLibraryCatalogService.LibraryStatus.UNKNOWN;
        }
        return unknown ? CryptoLibraryCatalogService.LibraryStatus.UNKNOWN : CryptoLibraryCatalogService.LibraryStatus.OK;
    }

    private static int count(Evidence evidence, CbomCryptoFunctionClass function, CbomQuantumClass quantumClass) {
        return evidence.counts().getOrDefault(function, Map.of()).getOrDefault(quantumClass, 0);
    }

    private static boolean alternative(Evidence evidence, CbomCryptoFunctionClass function) {
        return count(evidence, function, CbomQuantumClass.HYBRID) > 0 || count(evidence, function, CbomQuantumClass.PQC) > 0;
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
