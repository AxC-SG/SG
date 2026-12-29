package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.util.VersionUtil;
import java.net.URI;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The cryptographic library catalog (plan B5): which version of each common library first supports
 * ML-KEM, ML-DSA, SLH-DSA and hybrid TLS key exchange. The catalog is platform reference data
 * ({@code platform.crypto_library_catalog}) and never holds tenant data; a tenant's in-house forks are
 * described by its own overrides ({@code crypto_library_overrides}).
 */
@Service
public class CryptoLibraryCatalogService {

    public enum VersionScheme { SEMVER, NONE }

    private static final java.util.regex.Pattern COMMIT_HASH = java.util.regex.Pattern.compile(
            "(?i)[0-9a-f]{40}|[0-9a-f]{64}|(?=[0-9]*[a-f])(?=[a-f]*[0-9])[0-9a-f]{7,39}");

    public enum AssessmentScope { PUBLIC_KEY_PROVIDER, CONTEXT_REQUIRED }

    /** Per library: the application's PQC position with that library. */
    public enum LibraryStatus { OK, UPGRADE_NEEDED, UNKNOWN, USAGE_ASSESSED }

    /** A tenant's statement about a library the catalog lacks or describes wrongly for its fork. */
    public enum OverrideStatus { PQC_READY, UPGRADE_NEEDED, NOT_CRYPTO }

    /** Whether a library offers post-quantum algorithms for one function. UNKNOWN is not "no": nobody has checked. */
    public enum FunctionSupport { SUPPORTED, UNSUPPORTED, UNKNOWN, NOT_APPLICABLE }

    /**
     * What a library can do, per function. {@code parameterSets} limits an algorithm to the sets named (comma-separated);
     * an algorithm it does not name is not limited. The condition is what a build or runtime needs for the support to hold.
     */
    public record Capabilities(FunctionSupport keyEstablishment, FunctionSupport signature, String parameterSets,
                               String condition, ConditionStatus conditionStatus, String conditionEvidence) {
        boolean conditionHolds() {
            return conditionStatus == ConditionStatus.MET || conditionStatus == ConditionStatus.NOT_APPLICABLE;
        }
        /** What the first versions alone say, for a caller that sends no capabilities. */
        static Capabilities of(boolean keyVersion, boolean signatureVersion, boolean unsupported) {
            FunctionSupport otherwise = unsupported ? FunctionSupport.UNSUPPORTED : FunctionSupport.UNKNOWN;
            return new Capabilities(keyVersion ? FunctionSupport.SUPPORTED : otherwise,
                    signatureVersion ? FunctionSupport.SUPPORTED : otherwise, null, null, ConditionStatus.NOT_APPLICABLE, null);
        }
    }

    public record Entry(String libraryKey, String displayName, String purlType, String purlName, String cpeVendor,
                        String cpeProduct, VersionScheme versionScheme, String mlKemMinVersion, String mlDsaMinVersion,
                        String slhDsaMinVersion, String hybridTlsMinVersion, boolean pqcSupported, String sourceUrl,
                        LocalDate reviewedAt, int catalogVersion, String note, AssessmentScope assessmentScope,
                        Capabilities capabilities) {

        public Entry {
            assessmentScope = assessmentScope == null ? AssessmentScope.PUBLIC_KEY_PROVIDER : assessmentScope;
            capabilities = capabilities != null ? capabilities : Capabilities.of(mlKemMinVersion != null || hybridTlsMinVersion != null,
                    mlDsaMinVersion != null || slhDsaMinVersion != null, !pqcSupported && assessmentScope == AssessmentScope.PUBLIC_KEY_PROVIDER);
        }

        public Entry(String libraryKey, String displayName, String purlType, String purlName, String cpeVendor,
                     String cpeProduct, VersionScheme versionScheme, String mlKemMinVersion, String mlDsaMinVersion,
                     String slhDsaMinVersion, String hybridTlsMinVersion, boolean pqcSupported, String sourceUrl,
                     LocalDate reviewedAt, int catalogVersion, String note, AssessmentScope assessmentScope) {
            this(libraryKey, displayName, purlType, purlName, cpeVendor, cpeProduct, versionScheme, mlKemMinVersion,
                    mlDsaMinVersion, slhDsaMinVersion, hybridTlsMinVersion, pqcSupported, sourceUrl, reviewedAt,
                    catalogVersion, note, assessmentScope, null);
        }

        public Entry(String libraryKey, String displayName, String purlType, String purlName, String cpeVendor,
                     String cpeProduct, VersionScheme versionScheme, String mlKemMinVersion, String mlDsaMinVersion,
                     String slhDsaMinVersion, String hybridTlsMinVersion, boolean pqcSupported, String sourceUrl,
                     LocalDate reviewedAt, int catalogVersion, String note) {
            this(libraryKey, displayName, purlType, purlName, cpeVendor, cpeProduct, versionScheme, mlKemMinVersion,
                    mlDsaMinVersion, slhDsaMinVersion, hybridTlsMinVersion, pqcSupported, sourceUrl, reviewedAt,
                    catalogVersion, note, AssessmentScope.PUBLIC_KEY_PROVIDER);
        }

        /** The first version that can protect key establishment: ML-KEM, else hybrid TLS. */
        public String readyVersion() {
            return mlKemMinVersion != null ? mlKemMinVersion : hybridTlsMinVersion;
        }

        String signatureVersion() {
            return mlDsaMinVersion != null ? mlDsaMinVersion : slhDsaMinVersion;
        }
    }

    /** Whether a build or runtime condition of a capability holds. Only MET and NOT_APPLICABLE let the capability count. */
    public enum ConditionStatus { MET, NOT_MET, UNKNOWN, NOT_APPLICABLE }

    /**
     * What backs a PQC-ready override: the source, the algorithms with their parameter sets and operations, the review
     * date, and any condition the build must meet (a provider, a build option).
     */
    public record OverrideEvidence(String sourceUrl, String scope, LocalDate reviewedAt, String condition, ConditionStatus conditionStatus) {
        boolean complete() {
            return https(sourceUrl) && blank(scope) != null && reviewedAt != null
                    && (conditionStatus == ConditionStatus.NOT_APPLICABLE || conditionStatus == ConditionStatus.MET && blank(condition) != null);
        }
        boolean empty() {
            return blank(sourceUrl) == null && blank(scope) == null && reviewedAt == null && blank(condition) == null && conditionStatus == null;
        }
    }

    /**
     * A tenant's verdict on a package. The optional minimum versions describe the tenant's own build: with a
     * PQC_READY status and a key-establishment version (ML-KEM, else hybrid TLS) the package is PQC-ready only from there.
     * Without complete {@link OverrideEvidence} a PQC_READY status is the tenant's assertion, not a verified capability.
     */
    public record Override(String purlName, OverrideStatus status, String note, String updatedBy, java.time.Instant updatedAt,
                           String mlKemMinVersion, String mlDsaMinVersion, String slhDsaMinVersion, String hybridTlsMinVersion,
                           OverrideEvidence evidence) {

        public Override(String purlName, OverrideStatus status, String note, String updatedBy, java.time.Instant updatedAt,
                        String mlKemMinVersion, String mlDsaMinVersion, String slhDsaMinVersion, String hybridTlsMinVersion) {
            this(purlName, status, note, updatedBy, updatedAt, mlKemMinVersion, mlDsaMinVersion, slhDsaMinVersion, hybridTlsMinVersion, null);
        }

        boolean verified() { return evidence != null && evidence.complete() && (readyVersion() != null || signatureVersion() != null); }

        String signatureVersion() {
            return mlDsaMinVersion != null ? mlDsaMinVersion : slhDsaMinVersion;
        }

        public Override(String purlName, OverrideStatus status, String note, String updatedBy, java.time.Instant updatedAt) {
            this(purlName, status, note, updatedBy, updatedAt, null, null, null, null);
        }

        String readyVersion() {
            return mlKemMinVersion != null ? mlKemMinVersion : hybridTlsMinVersion;
        }
    }

    /** The position of a library version in one function. */
    public record FunctionAssessment(LibraryStatus status, String reason, String readyVersion) { }

    /**
     * A library version's position. {@code keyEstablishment} and {@code signature} are null when the function does not
     * apply or nothing is known about the library; {@code usedFor} names the functions the CBOM shows the application
     * using it for, and the overall status then answers for exactly those.
     */
    public record Assessment(String library, String version, LibraryStatus status, String reason, String readyVersion,
                             String libraryKey, FunctionAssessment keyEstablishment, FunctionAssessment signature, List<String> usedFor) {
        public Assessment {
            usedFor = usedFor == null ? List.of() : List.copyOf(usedFor);
        }
        public Assessment(String library, String version, LibraryStatus status, String reason, String readyVersion, String libraryKey) {
            this(library, version, status, reason, readyVersion, libraryKey, null, null, List.of());
        }
        Assessment with(LibraryStatus newStatus, String newReason) {
            return new Assessment(library, version, newStatus, newReason, readyVersion, libraryKey, keyEstablishment, signature, usedFor);
        }
        private Assessment withFunctions(FunctionAssessment key, FunctionAssessment sign) {
            return new Assessment(library, version, status, reason, readyVersion, libraryKey, key, sign, usedFor);
        }
    }

    /** An algorithm the application uses from a library: its function and its name. */
    public record Use(CbomCryptoFunctionClass function, String algorithm) { }

    /** A package URL split into its type and lowercased namespace/name, without version or qualifiers. */
    public record Purl(String type, String name, String version) {
        public static Optional<Purl> parse(String purl) {
            if (purl == null || !purl.regionMatches(true, 0, "pkg:", 0, 4)) return Optional.empty();
            String body = purl.substring(4);
            int cut = indexOfAny(body, '?', '#');
            if (cut >= 0) body = body.substring(0, cut);
            int slash = body.indexOf('/');
            if (slash <= 0 || slash == body.length() - 1) return Optional.empty();
            String type = body.substring(0, slash).toLowerCase(Locale.ROOT);
            String rest = body.substring(slash + 1);
            String version = null;
            int at = rest.lastIndexOf('@');
            if (at > 0) {
                version = java.net.URLDecoder.decode(rest.substring(at + 1), java.nio.charset.StandardCharsets.UTF_8);
                rest = rest.substring(0, at);
            }
            String name = java.net.URLDecoder.decode(rest, java.nio.charset.StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            return Optional.of(new Purl(type, name, version == null || version.isBlank() ? null : version));
        }

        private static int indexOfAny(String value, char a, char b) {
            int first = value.indexOf(a), second = value.indexOf(b);
            if (first < 0) return second;
            return second < 0 ? first : Math.min(first, second);
        }
    }

    private static final Pattern KEY = Pattern.compile("[a-z0-9][a-z0-9-]{1,62}");
    private final JdbcTemplate jdbc;

    public CryptoLibraryCatalogService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Entry> catalog() {
        return jdbc.query("""
                select library_key, display_name, purl_type, purl_name, cpe_vendor, cpe_product, version_scheme,
                       ml_kem_min_version, ml_dsa_min_version, slh_dsa_min_version, hybrid_tls_min_version,
                       pqc_supported, source_url, reviewed_at, catalog_version, note, assessment_scope,
                       key_establishment_support, signature_support, parameter_sets, build_condition, build_condition_status, build_condition_evidence
                  from platform.crypto_library_catalog order by display_name
                """, (rs, row) -> new Entry(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                rs.getString(5), rs.getString(6), VersionScheme.valueOf(rs.getString(7)), rs.getString(8), rs.getString(9),
                rs.getString(10), rs.getString(11), rs.getBoolean(12), rs.getString(13),
                rs.getDate(14).toLocalDate(), rs.getInt(15), rs.getString(16), AssessmentScope.valueOf(rs.getString(17)),
                new Capabilities(FunctionSupport.valueOf(rs.getString(18)), FunctionSupport.valueOf(rs.getString(19)), rs.getString(20),
                        rs.getString(21), ConditionStatus.valueOf(rs.getString(22)), rs.getString(23))));
    }

    /** Replaces the whole catalog (platform owner). Each changed entry's catalog version increases by one. */
    @Transactional
    public List<Entry> replace(List<Entry> entries) {
        validate(entries);
        Map<String, Entry> current = new HashMap<>();
        for (Entry entry : catalog()) current.put(entry.libraryKey(), entry);
        jdbc.update("delete from platform.crypto_library_catalog");
        for (Entry entry : entries) {
            Entry before = current.get(entry.libraryKey());
            int version = before == null ? 1 : sameContent(before, entry) ? before.catalogVersion() : before.catalogVersion() + 1;
            jdbc.update("""
                    insert into platform.crypto_library_catalog (library_key, display_name, purl_type, purl_name, cpe_vendor,
                        cpe_product, version_scheme, ml_kem_min_version, ml_dsa_min_version, slh_dsa_min_version,
                        hybrid_tls_min_version, pqc_supported, source_url, reviewed_at, catalog_version, note, assessment_scope,
                        key_establishment_support, signature_support, parameter_sets, build_condition, build_condition_status,
                        build_condition_evidence, updated_at)
                    values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, now())
                    """, entry.libraryKey(), entry.displayName().trim(), lower(entry.purlType()), lower(entry.purlName()),
                    lower(entry.cpeVendor()), lower(entry.cpeProduct()), entry.versionScheme().name(), blank(entry.mlKemMinVersion()),
                    blank(entry.mlDsaMinVersion()), blank(entry.slhDsaMinVersion()), blank(entry.hybridTlsMinVersion()),
                    entry.pqcSupported(), entry.sourceUrl().trim(), java.sql.Date.valueOf(entry.reviewedAt()), version,
                    blank(entry.note()), entry.assessmentScope().name(), entry.capabilities().keyEstablishment().name(),
                    entry.capabilities().signature().name(), blank(entry.capabilities().parameterSets()), blank(entry.capabilities().condition()),
                    entry.capabilities().conditionStatus().name(), blank(entry.capabilities().conditionEvidence()));
        }
        return catalog();
    }

    static void validate(List<Entry> entries) {
        List<String> problems = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        Set<String> purls = new HashSet<>();
        for (Entry entry : entries) {
            String key = entry.libraryKey();
            if (key == null || !KEY.matcher(key).matches()) {
                problems.add("Library key '" + key + "' must be 2-63 lowercase letters, digits or dashes.");
                continue;
            }
            if (!keys.add(key)) problems.add("Library key " + key + " appears twice.");
            if (entry.displayName() == null || entry.displayName().isBlank()) problems.add(key + ": a display name is required.");
            if (entry.versionScheme() == null) problems.add(key + ": a version scheme is required.");
            if ((entry.purlType() == null) != (entry.purlName() == null)) problems.add(key + ": give both the purl type and name.");
            if (entry.purlType() != null && !purls.add(lower(entry.purlType()) + "/" + lower(entry.purlName()))) {
                problems.add(key + ": package " + entry.purlType() + "/" + entry.purlName() + " is already listed.");
            }
            if (entry.purlType() == null && entry.cpeProduct() == null) problems.add(key + ": give a purl or a CPE product to match on.");
            boolean anyVersion = entry.mlKemMinVersion() != null || entry.mlDsaMinVersion() != null
                    || entry.slhDsaMinVersion() != null || entry.hybridTlsMinVersion() != null;
            if (entry.assessmentScope() == AssessmentScope.CONTEXT_REQUIRED && (anyVersion || entry.pqcSupported())) problems.add(key + ": a context-required library cannot claim PQC support or minimum versions.");
            if (!entry.pqcSupported() && anyVersion) problems.add(key + ": a library without PQC support lists no minimum versions.");
            validateCapabilities(key, entry, problems);
            if (!https(entry.sourceUrl())) problems.add(key + ": the source must be an https URL.");
            if (entry.reviewedAt() == null || entry.reviewedAt().isAfter(LocalDate.now().plusDays(1))) {
                problems.add(key + ": the review date is required and cannot be in the future.");
            }
        }
        if (!problems.isEmpty()) throw new IllegalArgumentException(String.join(" ", problems));
    }

    private static void validateCapabilities(String key, Entry entry, List<String> problems) {
        Capabilities can = entry.capabilities();
        if (can.keyEstablishment() == null || can.signature() == null || can.conditionStatus() == null) {
            problems.add(key + ": give key-exchange support, signature support and a condition status.");
            return;
        }
        if (can.keyEstablishment() != FunctionSupport.SUPPORTED && entry.readyVersion() != null) {
            problems.add(key + ": an ML-KEM or hybrid TLS version needs key-exchange support.");
        }
        if (can.signature() != FunctionSupport.SUPPORTED && entry.signatureVersion() != null) {
            problems.add(key + ": an ML-DSA or SLH-DSA version needs signature support.");
        }
        boolean supported = can.keyEstablishment() == FunctionSupport.SUPPORTED || can.signature() == FunctionSupport.SUPPORTED;
        if (supported && !entry.pqcSupported()) problems.add(key + ": a library without PQC support supports neither function.");
        if ((blank(can.condition()) == null) != (can.conditionStatus() == ConditionStatus.NOT_APPLICABLE)) {
            problems.add(key + ": give a build condition and its status, or neither.");
        }
        if (can.conditionStatus() == ConditionStatus.MET && blank(can.conditionEvidence()) == null) {
            problems.add(key + ": a condition that is met needs its evidence.");
        }
    }

    public List<Override> overrides(Tenant tenant) {
        return jdbc.query("""
                select purl_name, status, note, updated_by, updated_at, ml_kem_min_version, ml_dsa_min_version,
                       slh_dsa_min_version, hybrid_tls_min_version, evidence_url, evidence_scope, evidence_reviewed_at,
                       evidence_condition, evidence_condition_status
                  from crypto_library_overrides where tenant_id = ? order by purl_name
                """, (rs, row) -> new Override(rs.getString(1), OverrideStatus.valueOf(rs.getString(2)), rs.getString(3),
                rs.getString(4), rs.getTimestamp(5).toInstant(), rs.getString(6), rs.getString(7), rs.getString(8),
                rs.getString(9), evidence(rs)), tenant.getId());
    }

    private static OverrideEvidence evidence(java.sql.ResultSet rs) throws java.sql.SQLException {
        java.sql.Date reviewed = rs.getDate(12);
        String status = rs.getString(14);
        OverrideEvidence evidence = new OverrideEvidence(rs.getString(10), rs.getString(11), reviewed == null ? null : reviewed.toLocalDate(),
                rs.getString(13), status == null ? null : ConditionStatus.valueOf(status));
        return evidence.empty() ? null : evidence;
    }

    private static void validateEvidence(String name, Override override) {
        OverrideEvidence evidence = override.evidence();
        if (evidence == null || evidence.empty()) return;
        if (override.status() != OverrideStatus.PQC_READY) {
            throw new IllegalArgumentException("Override " + name + ": evidence applies only to a PQC-ready status.");
        }
        if (blank(evidence.sourceUrl()) != null && (!https(evidence.sourceUrl()) || evidence.sourceUrl().trim().length() > 500)) {
            throw new IllegalArgumentException("Override " + name + ": the evidence source must be an https URL of at most 500 characters.");
        }
        if (evidence.scope() != null && evidence.scope().length() > 500 || evidence.condition() != null && evidence.condition().length() > 500) {
            throw new IllegalArgumentException("Override " + name + ": evidence text is at most 500 characters.");
        }
        if (evidence.reviewedAt() != null && evidence.reviewedAt().isAfter(LocalDate.now().plusDays(1))) {
            throw new IllegalArgumentException("Override " + name + ": the evidence review date cannot be in the future.");
        }
    }

    /** Replaces the tenant's overrides. The purl name is the package's namespace/name, lowercased. */
    @Transactional
    public List<Override> replaceOverrides(Tenant tenant, List<Override> overrides, String actor) {
        Set<String> seen = new HashSet<>();
        for (Override override : overrides) {
            String name = lower(override.purlName());
            if (name == null || name.length() > 200) throw new IllegalArgumentException("Each override names a package (at most 200 characters).");
            if (override.status() == null) throw new IllegalArgumentException("Override " + name + " needs a status.");
            if (override.note() != null && override.note().length() > 500) throw new IllegalArgumentException("Notes are at most 500 characters.");
            if (!seen.add(name)) throw new IllegalArgumentException("Package " + name + " is overridden twice.");
            for (String version : new String[] {override.mlKemMinVersion(), override.mlDsaMinVersion(), override.slhDsaMinVersion(),
                    override.hybridTlsMinVersion()}) {
                if (blank(version) == null) continue;
                if (override.status() != OverrideStatus.PQC_READY) {
                    throw new IllegalArgumentException("Override " + name + ": minimum versions apply only to a PQC-ready status.");
                }
                if (version.trim().length() > 64) throw new IllegalArgumentException("Override " + name + ": a version is at most 64 characters.");
            }
        }
        for (Override override : overrides) validateEvidence(lower(override.purlName()), override);
        jdbc.update("delete from crypto_library_overrides where tenant_id = ?", tenant.getId());
        for (Override override : overrides) {
            OverrideEvidence evidence = override.evidence() == null ? new OverrideEvidence(null, null, null, null, null) : override.evidence();
            jdbc.update("""
                    insert into crypto_library_overrides (tenant_id, purl_name, status, note, updated_by, updated_at,
                        ml_kem_min_version, ml_dsa_min_version, slh_dsa_min_version, hybrid_tls_min_version, evidence_url,
                        evidence_scope, evidence_reviewed_at, evidence_condition, evidence_condition_status)
                    values (?, ?, ?, ?, ?, now(), ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, tenant.getId(), lower(override.purlName()), override.status().name(), blank(override.note()), actor,
                    blank(override.mlKemMinVersion()), blank(override.mlDsaMinVersion()), blank(override.slhDsaMinVersion()),
                    blank(override.hybridTlsMinVersion()), blank(evidence.sourceUrl()), blank(evidence.scope()),
                    evidence.reviewedAt() == null ? null : java.sql.Date.valueOf(evidence.reviewedAt()), blank(evidence.condition()),
                    evidence.conditionStatus() == null ? null : evidence.conditionStatus().name());
        }
        return overrides(tenant);
    }

    /**
     * The PQC position of one library version against the catalog and the tenant's overrides. Returns
     * empty when the package is not a known cryptographic library (and no override names it).
     */
    /** An explicit tenant exclusion is different from a missing catalog assessment. */
    public static boolean excludedByOverride(String purl, String fallbackName, List<Override> overrides) {
        String name = Purl.parse(purl).map(Purl::name).orElse(lower(fallbackName));
        return overrides.stream().filter(override -> override.purlName().equals(name)).findFirst()
                .map(override -> override.status() == OverrideStatus.NOT_CRYPTO).orElse(false);
    }

    /**
     * The position of a library for what the application uses it for. The functions decide: a library with only
     * post-quantum key exchange is not ready for signatures, and one with only signatures is ready for exactly those.
     */
    static Assessment forUse(Assessment assessment, List<Use> uses, List<Entry> catalog) {
        if (uses.isEmpty() || assessment.keyEstablishment() == null && assessment.signature() == null) return assessment;
        String limits = catalog.stream().filter(entry -> entry.libraryKey().equals(assessment.libraryKey())).findFirst()
                .map(entry -> entry.capabilities().parameterSets()).orElse(null);
        FunctionAssessment worst = null;
        Set<String> functions = new java.util.TreeSet<>();
        for (Use use : uses) {
            boolean signing = use.function() == CbomCryptoFunctionClass.SIGNATURE;
            functions.add(signing ? "SIGNATURE" : "KEY_ESTABLISHMENT");
            FunctionAssessment function = signing ? assessment.signature() : assessment.keyEstablishment();
            if (function == null) {
                function = new FunctionAssessment(LibraryStatus.UNKNOWN, "The catalog says " + (signing ? "signatures do" : "key exchange does")
                        + " not apply to " + assessment.library() + ", but the CBOM shows it used for " + use.algorithm() + ".", null);
            } else if (function.status() == LibraryStatus.OK && outside(limits, use.algorithm())) {
                function = new FunctionAssessment(LibraryStatus.UNKNOWN, assessment.library() + " is recorded with " + limits
                        + " only; the CBOM shows " + use.algorithm() + ".", function.readyVersion());
            }
            if (worst == null || severity(function.status()) > severity(worst.status())) worst = function;
        }
        return new Assessment(assessment.library(), assessment.version(), worst.status(), worst.reason(), worst.readyVersion(),
                assessment.libraryKey(), assessment.keyEstablishment(), assessment.signature(), List.copyOf(functions));
    }

    private static int severity(LibraryStatus status) {
        return switch (status) { case UPGRADE_NEEDED -> 2; case UNKNOWN -> 1; default -> 0; };
    }

    private static final Pattern PARAMETER_SET = Pattern.compile("(mlkem|mldsa|slhdsa(?:sha2|shake)?)([0-9]+[sf]?)");

    /** True when the recorded sets limit this algorithm and leave out the set its name gives. */
    private static boolean outside(String limits, String algorithm) {
        if (limits == null || algorithm == null) return false;
        var used = PARAMETER_SET.matcher(collapse(algorithm));
        if (!used.find()) return false;
        String family = used.group(1).startsWith("slhdsa") ? "slhdsa" : used.group(1);
        boolean limited = false;
        for (String set : limits.split(",")) {
            String recorded = collapse(set);
            if (recorded.equals(used.group())) return false;
            limited |= recorded.startsWith(family);
        }
        return limited;
    }

    private static String collapse(String value) {
        return value.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    }

    private static FunctionAssessment function(Entry entry, boolean signing, String version) {
        String name = entry.displayName();
        String algorithm = signing ? entry.mlDsaMinVersion() != null || entry.slhDsaMinVersion() == null ? "ML-DSA" : "SLH-DSA"
                : entry.mlKemMinVersion() != null || entry.hybridTlsMinVersion() == null ? "ML-KEM" : "hybrid TLS key exchange";
        String ready = signing ? entry.signatureVersion() : entry.readyVersion();
        Capabilities can = entry.capabilities();
        String use = signing ? "signatures" : "key exchange";
        return switch (signing ? can.signature() : can.keyEstablishment()) {
            case NOT_APPLICABLE -> null;
            case UNSUPPORTED -> new FunctionAssessment(LibraryStatus.UPGRADE_NEEDED,
                    name + " has no post-quantum " + use + "; plan a migration if the application uses it for that.", null);
            case UNKNOWN -> new FunctionAssessment(LibraryStatus.UNKNOWN,
                    "The catalog does not say whether " + name + " has post-quantum " + use + ".", null);
            case SUPPORTED -> {
                if (ready == null || entry.versionScheme() == VersionScheme.NONE || version == null || isCommitHash(version)) {
                    yield new FunctionAssessment(LibraryStatus.UNKNOWN, name + " supports " + algorithm + (ready == null ? "" : " from " + ready)
                            + ", but the recorded version cannot be compared.", ready);
                }
                if (VersionUtil.compare(version, ready) < 0) {
                    yield new FunctionAssessment(LibraryStatus.UPGRADE_NEEDED,
                            "Upgrade " + name + " from " + version + " to " + ready + " or later for " + algorithm + ".", ready);
                }
                if (!can.conditionHolds()) {
                    yield new FunctionAssessment(LibraryStatus.UNKNOWN, conditionText(name + " " + version + " supports " + algorithm, can), ready);
                }
                yield new FunctionAssessment(LibraryStatus.OK, name + " " + version + " supports " + algorithm + ".", ready);
            }
        };
    }

    private static String conditionText(String supports, Capabilities can) {
        return supports + " only on a condition that is " + (can.conditionStatus() == ConditionStatus.NOT_MET ? "not met" : "not confirmed")
                + ": " + can.condition() + ". Record what you know about your build as an override.";
    }

    public static Optional<Assessment> assess(String purl, String fallbackName, String version, List<Entry> catalog,
                                              List<Override> overrides) {
        Optional<Purl> parsed = Purl.parse(purl);
        String name = parsed.map(Purl::name).orElse(lower(fallbackName));
        String resolvedVersion = version != null ? version : parsed.map(Purl::version).orElse(null);
        if (name == null) return Optional.empty();
        for (Override override : overrides) {
            if (!override.purlName().equals(name)) continue;
            return switch (override.status()) {
                case NOT_CRYPTO -> Optional.empty();
                case PQC_READY -> Optional.of(assessReadyOverride(name, resolvedVersion, override));
                case UPGRADE_NEEDED -> Optional.of(new Assessment(name, resolvedVersion, LibraryStatus.UPGRADE_NEEDED,
                        "Marked as needing an upgrade by your workspace" + note(override), null, null));
            };
        }
        Optional<Entry> match = catalog.stream().filter(entry -> parsed.isPresent()
                ? parsed.get().type().equals(entry.purlType()) && name.equals(entry.purlName())
                : entry.cpeProduct() != null && name.equals(entry.cpeProduct())).findFirst();
        if (match.isEmpty()) return Optional.empty();
        Entry entry = match.get();
        if (entry.assessmentScope() != AssessmentScope.CONTEXT_REQUIRED) {
            Assessment assessed = assessProvider(entry, resolvedVersion).withFunctions(function(entry, false, resolvedVersion),
                    function(entry, true, resolvedVersion));
            // A version that would do is not enough when the build condition is open.
            return Optional.of(assessed.status() != LibraryStatus.OK || entry.capabilities().conditionHolds() ? assessed
                    : assessed.with(LibraryStatus.UNKNOWN, assessed.keyEstablishment().reason()));
        }
        return Optional.of(new Assessment(entry.displayName(), resolvedVersion, LibraryStatus.UNKNOWN,
                "Recognized cryptographic library; usage evidence is required to assess PQC applicability."
                        + (entry.note() == null ? "" : " " + entry.note()), null, entry.libraryKey()));
    }

    /** The position without usage information: key exchange leads, because recorded traffic can be decrypted later. */
    private static Assessment assessProvider(Entry entry, String resolvedVersion) {
        if (!entry.pqcSupported()) {
            return new Assessment(entry.displayName(), resolvedVersion, LibraryStatus.UPGRADE_NEEDED,
                    entry.displayName() + " has no catalogued post-quantum public-key support; plan migration if used for key establishment or signatures."
                            + (entry.note() == null ? "" : " " + entry.note()),
                    null, entry.libraryKey());
        }
        String ready = entry.readyVersion();
        String signatures = entry.mlDsaMinVersion() != null ? "ML-DSA from " + entry.mlDsaMinVersion()
                : entry.slhDsaMinVersion() != null ? "SLH-DSA from " + entry.slhDsaMinVersion() : null;
        if (ready == null && signatures != null) {
            return new Assessment(entry.displayName(), resolvedVersion, LibraryStatus.UNKNOWN,
                    entry.displayName() + " supports post-quantum signatures (" + signatures + "); the catalog records no post-quantum "
                            + "key exchange for it. Confirm which of the two the application uses it for.", null, entry.libraryKey());
        }
        if (entry.versionScheme() == VersionScheme.NONE || ready == null) {
            return new Assessment(entry.displayName(), resolvedVersion, LibraryStatus.UNKNOWN,
                    entry.displayName() + " is not versioned; confirm the build includes ML-KEM.", ready, entry.libraryKey());
        }
        if (resolvedVersion == null) {
            return new Assessment(entry.displayName(), null, LibraryStatus.UNKNOWN,
                    "The version is not recorded; " + entry.displayName() + " supports ML-KEM from " + ready + ".",
                    ready, entry.libraryKey());
        }
        if (isCommitHash(resolvedVersion)) {
            return new Assessment(entry.displayName(), resolvedVersion, LibraryStatus.UNKNOWN,
                    "The recorded version is a source commit, not a release; " + entry.displayName() + " supports ML-KEM from " + ready + ".",
                    ready, entry.libraryKey());
        }
        if (VersionUtil.compare(resolvedVersion, ready) >= 0) {
            return new Assessment(entry.displayName(), resolvedVersion, LibraryStatus.OK,
                    entry.displayName() + " " + resolvedVersion + " supports ML-KEM.", ready, entry.libraryKey());
        }
        return new Assessment(entry.displayName(), resolvedVersion, LibraryStatus.UPGRADE_NEEDED,
                "Upgrade " + entry.displayName() + " from " + resolvedVersion + " to " + ready + " or later for ML-KEM.",
                ready, entry.libraryKey());
    }

    /** A full Git hash, or an abbreviated one that mixes digits and a-f. It has no order, so no minimum version applies to it. */
    static boolean isCommitHash(String version) {
        return COMMIT_HASH.matcher(version.trim()).matches();
    }

    /** A PQC-ready override is plain, or PQC-ready only from the tenant's own minimum version. */
    private static Assessment assessReadyOverride(String name, String version, Override override) {
        Assessment claimed = claimedByOverride(name, version, override);
        if (override.verified()) {
            Entry fork = new Entry(name, name, null, null, null, null, VersionScheme.SEMVER, override.mlKemMinVersion(), override.mlDsaMinVersion(),
                    override.slhDsaMinVersion(), override.hybridTlsMinVersion(), true, null, null, 1, null);
            return claimed.withFunctions(function(fork, false, version), function(fork, true, version));
        }
        if (claimed.status() != LibraryStatus.OK) return claimed;
        return new Assessment(name, version, LibraryStatus.UNKNOWN, "Marked PQC-ready by you; not independently verified. To count it, record the "
                + "source, the algorithms and operations, the first supporting version, the review date and any build condition" + note(override),
                claimed.readyVersion(), null);
    }

    private static Assessment claimedByOverride(String name, String version, Override override) {
        String ready = override.readyVersion();
        if (ready == null && override.verified()) {
            return new Assessment(name, version, LibraryStatus.UNKNOWN, "Your workspace records post-quantum signatures for " + name
                    + ", but no key exchange. Confirm which of the two the application uses it for.", null, null);
        }
        if (ready == null) {
            return new Assessment(name, version, LibraryStatus.OK, "Marked PQC-ready by your workspace" + note(override), null, null);
        }
        if (version == null) {
            return new Assessment(name, null, LibraryStatus.UNKNOWN,
                    "The version is not recorded; your workspace marks " + name + " PQC-ready from " + ready + ".", ready, null);
        }
        if (isCommitHash(version)) {
            return new Assessment(name, version, LibraryStatus.UNKNOWN, "The recorded version is a source commit, not a release; your workspace marks "
                    + name + " PQC-ready from " + ready + ".", ready, null);
        }
        if (VersionUtil.compare(version, ready) >= 0) {
            return new Assessment(name, version, LibraryStatus.OK,
                    "Your workspace marks " + name + " " + version + " PQC-ready (from " + ready + ").", ready, null);
        }
        return new Assessment(name, version, LibraryStatus.UPGRADE_NEEDED,
                "Upgrade " + name + " from " + version + " to " + ready + " or later; your workspace marks it PQC-ready from there.",
                ready, null);
    }

    private static boolean sameContent(Entry a, Entry b) {
        return a.assessmentScope() == b.assessmentScope() && a.capabilities().equals(b.capabilities())
                && java.util.Objects.equals(a.displayName(), b.displayName()) && java.util.Objects.equals(a.purlType(), lower(b.purlType()))
                && java.util.Objects.equals(a.purlName(), lower(b.purlName())) && java.util.Objects.equals(a.cpeVendor(), lower(b.cpeVendor()))
                && java.util.Objects.equals(a.cpeProduct(), lower(b.cpeProduct())) && a.versionScheme() == b.versionScheme()
                && java.util.Objects.equals(a.mlKemMinVersion(), blank(b.mlKemMinVersion()))
                && java.util.Objects.equals(a.mlDsaMinVersion(), blank(b.mlDsaMinVersion()))
                && java.util.Objects.equals(a.slhDsaMinVersion(), blank(b.slhDsaMinVersion()))
                && java.util.Objects.equals(a.hybridTlsMinVersion(), blank(b.hybridTlsMinVersion()))
                && a.pqcSupported() == b.pqcSupported() && java.util.Objects.equals(a.sourceUrl(), b.sourceUrl())
                && java.util.Objects.equals(a.reviewedAt(), b.reviewedAt()) && java.util.Objects.equals(a.note(), blank(b.note()));
    }

    private static String note(Override override) {
        return override.note() == null ? "." : ": " + override.note();
    }

    private static boolean https(String url) {
        try {
            URI uri = URI.create(url == null ? "" : url.trim());
            return "https".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String lower(String value) {
        return value == null || value.isBlank() ? null : value.trim().toLowerCase(Locale.ROOT);
    }

    private static String blank(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
