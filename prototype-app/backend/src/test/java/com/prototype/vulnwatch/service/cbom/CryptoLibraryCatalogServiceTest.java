package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.ConditionStatus;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.Entry;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.LibraryStatus;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.Override;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.OverrideEvidence;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.OverrideStatus;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.VersionScheme;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;

class CryptoLibraryCatalogServiceTest {

    private static Entry entry(String key, String type, String name, VersionScheme scheme, String mlKem, String hybrid, boolean pqc) {
        return new Entry(key, key.toUpperCase(), type, name, null, key, scheme, mlKem, mlKem, null, hybrid, pqc,
                "https://example.test/" + key, LocalDate.of(2026, 12, 20), 1, null);
    }

    private static final List<Entry> CATALOG = List.of(
            entry("bouncy-castle", "maven", "org.bouncycastle/bcprov-jdk18on", VersionScheme.SEMVER, "1.79", null, true),
            entry("go", "golang", "stdlib", VersionScheme.SEMVER, null, "1.24", true),
            entry("boringssl", "generic", "boringssl", VersionScheme.NONE, null, null, true),
            entry("libsodium", "generic", "libsodium", VersionScheme.SEMVER, null, null, false));

    @Test
    void contextRequiredLibrariesAreRecognizedWithoutInventingPqcSupportOrUpgradeRequirements() {
        Entry context = new Entry("crypto-js", "CryptoJS", "npm", "crypto-js", null, null,
                VersionScheme.SEMVER, null, null, null, null, false, "https://github.com/brix/crypto-js",
                LocalDate.of(2026, 12, 24), 1, "Symmetric, hash and KDF utilities.",
                CryptoLibraryCatalogService.AssessmentScope.CONTEXT_REQUIRED);
        for (String version : List.of("3.3.0", "99.0.0")) {
            var assessment = CryptoLibraryCatalogService.assess("pkg:npm/crypto-js@" + version, null, null,
                    List.of(context), List.of()).orElseThrow();
            assertThat(assessment.status()).isEqualTo(LibraryStatus.UNKNOWN);
            assertThat(assessment.reason()).contains("usage evidence", "Symmetric");
            assertThat(assessment.readyVersion()).isNull();
        }
        assertThat(CryptoLibraryCatalogService.assess("pkg:npm/unrelated/crypto-js@3.3.0", null, null, List.of(context), List.of())).isEmpty();
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/crypto-js@3.3.0", null, null, List.of(context), List.of())).isEmpty();
        var exclusion = List.of(new Override("crypto-js", OverrideStatus.NOT_CRYPTO, "Tenant-specific", null, null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:npm/crypto-js@3.3.0", null, null, List.of(context), exclusion)).isEmpty();
        assertThat(CryptoLibraryCatalogService.assess("pkg:npm/crypto-js@3.3.0", null, null, List.of(context), List.of())).isPresent();
    }

    @Test
    void aSourceCommitIsNotComparedAsAVersion() {
        for (String commit : List.of("45b7043723da6ae132e2a96432d1eaa44e1ccda6", "0b7043723da6ae132e2a96432d1eaa44e1ccda6a", "45b7043", "abc7043")) {
            var assessment = CryptoLibraryCatalogService.assess("pkg:maven/org.bouncycastle/bcprov-jdk18on@" + commit, null, null, CATALOG, List.of()).orElseThrow();
            assertThat(assessment.status()).as(commit).isEqualTo(LibraryStatus.UNKNOWN);
            assertThat(assessment.reason()).contains("source commit").contains("1.79");
        }
        for (String release : List.of("1.79", "1.80.1", "20261216", "2.0-beta1")) {
            assertThat(CryptoLibraryCatalogService.assess("pkg:maven/org.bouncycastle/bcprov-jdk18on@" + release, null, null, CATALOG, List.of())
                    .orElseThrow().status()).as(release).isEqualTo(LibraryStatus.OK);
        }
        var fork = List.of(new Override("team/fork", OverrideStatus.PQC_READY, null, null, null, "2.0", null, null, null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/team/fork@45b7043", null, null, CATALOG, fork).orElseThrow().status())
                .isEqualTo(LibraryStatus.UNKNOWN);
    }

    @Test
    void explicitExclusionsAreNotConfusedWithUncataloguedLibraries() {
        var overrides = List.of(new CryptoLibraryCatalogService.Override("team/non-crypto", OverrideStatus.NOT_CRYPTO,
                "Reviewed by this tenant", "tester", java.time.Instant.now()));
        assertThat(CryptoLibraryCatalogService.excludedByOverride("pkg:maven/team/non-crypto@1.0", "non-crypto", overrides)).isTrue();
        assertThat(CryptoLibraryCatalogService.excludedByOverride("pkg:maven/other/non-crypto@1.0", "non-crypto", overrides)).isFalse();
        assertThat(CryptoLibraryCatalogService.excludedByOverride("pkg:maven/team/non-crypto@1.0", "non-crypto", List.of())).isFalse();
    }

    @Test
    void purlsSplitIntoTypeNameAndVersion() {
        assertThat(CryptoLibraryCatalogService.Purl.parse("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1?type=jar"))
                .contains(new CryptoLibraryCatalogService.Purl("maven", "org.bouncycastle/bcprov-jdk18on", "1.78.1"));
        assertThat(CryptoLibraryCatalogService.Purl.parse("pkg:npm/%40scope/Name#sub"))
                .contains(new CryptoLibraryCatalogService.Purl("npm", "@scope/name", null));
        assertThat(CryptoLibraryCatalogService.Purl.parse("maven:org/x")).isEmpty();
        assertThat(CryptoLibraryCatalogService.Purl.parse("pkg:maven")).isEmpty();
    }

    @Test
    void versionsAreAssessedAgainstTheFirstReadyVersion() {
        assertThat(assess("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1", null).status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(assess("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79", null).status()).isEqualTo(LibraryStatus.OK);
        assertThat(assess("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80", null).reason()).contains("supports ML-KEM");
        var unversioned = assess("pkg:maven/org.bouncycastle/bcprov-jdk18on", null);
        assertThat(unversioned.status()).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(unversioned.reason()).contains("from 1.79");
        assertThat(assess("pkg:golang/stdlib@1.23.4", null).readyVersion()).isEqualTo("1.24");
        assertThat(assess("pkg:golang/stdlib@1.23.4", null).status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(assess("pkg:generic/boringssl", null).status()).isEqualTo(LibraryStatus.UNKNOWN);
        var sodium = assess("pkg:generic/libsodium@1.0.20", null);
        assertThat(sodium.status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(sodium.reason()).contains("no catalogued post-quantum public-key support");
        assertThat(CryptoLibraryCatalogService.assess("pkg:npm/left-pad@1.0.0", null, null, CATALOG, List.of())).isEmpty();
        assertThat(CryptoLibraryCatalogService.assess(null, "Go", "1.24.1", CATALOG, List.of()).orElseThrow().status())
                .isEqualTo(LibraryStatus.OK);
    }

    @Test
    void tenantOverridesWinOverTheCatalog() {
        var ready = List.of(verified("org.bouncycastle/bcprov-jdk18on", "1.70", null, "backported"));
        var assessment = CryptoLibraryCatalogService.assess("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70", null, null, CATALOG, ready);
        assertThat(assessment.orElseThrow().status()).isEqualTo(LibraryStatus.OK);
        assertThat(assessment.orElseThrow().reason()).contains("1.70");
        var notCrypto = List.of(new Override("libsodium", OverrideStatus.NOT_CRYPTO, null, null, null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:generic/libsodium@1.0.20", null, null, CATALOG, notCrypto)).isEmpty();
        var fork = List.of(new Override("acme/crypto", OverrideStatus.UPGRADE_NEEDED, null, null, null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@2", null, null, CATALOG, fork).orElseThrow().status())
                .isEqualTo(LibraryStatus.UPGRADE_NEEDED);
    }

    @Test
    void aVersionedOverrideIsReadyOnlyFromTheTenantsOwnMinimumVersion() {
        var fork = List.of(verified("acme/crypto", "2.1", null, null));
        var below = CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@2.0", null, null, CATALOG, fork).orElseThrow();
        assertThat(below.status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(below.readyVersion()).isEqualTo("2.1");
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@2.1", null, null, CATALOG, fork).orElseThrow().status())
                .isEqualTo(LibraryStatus.OK);
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto", null, null, CATALOG, fork).orElseThrow().status())
                .isEqualTo(LibraryStatus.UNKNOWN);
        var hybridOnly = List.of(verified("acme/crypto", null, "3.0", null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@2.9", null, null, CATALOG, hybridOnly).orElseThrow().status())
                .isEqualTo(LibraryStatus.UPGRADE_NEEDED);
    }

    @Test
    void aReadyOverrideWithoutCompleteEvidenceIsAnAssertionNotACapability() {
        LocalDate reviewed = LocalDate.of(2026, 12, 20);
        String url = "https://example.test/fork";
        String scope = "ML-KEM-768 encapsulation";
        assertThat(rated(null, "2.1")).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated(new OverrideEvidence(url, null, null, null, null), "2.1")).as("a link alone").isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated(new OverrideEvidence("http://example.test", scope, reviewed, null, ConditionStatus.NOT_APPLICABLE), "2.1"))
                .isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated(new OverrideEvidence(url, scope, null, null, ConditionStatus.NOT_APPLICABLE), "2.1")).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated(new OverrideEvidence(url, scope, reviewed, "built with liboqs", ConditionStatus.NOT_MET), "2.1")).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated(new OverrideEvidence(url, scope, reviewed, "built with liboqs", ConditionStatus.UNKNOWN), "2.1")).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated(new OverrideEvidence(url, scope, reviewed, null, ConditionStatus.MET), "2.1")).as("met, but which?").isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated(new OverrideEvidence(url, scope, reviewed, null, ConditionStatus.NOT_APPLICABLE), null)).as("no first version")
                .isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated(new OverrideEvidence(url, scope, reviewed, "built with liboqs", ConditionStatus.MET), "2.1")).isEqualTo(LibraryStatus.OK);
        assertThat(rated(new OverrideEvidence(url, scope, reviewed, null, ConditionStatus.NOT_APPLICABLE), "2.1")).isEqualTo(LibraryStatus.OK);
        var asserted = List.of(new Override("acme/crypto", OverrideStatus.PQC_READY, "trust me", null, null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@3", null, null, CATALOG, asserted).orElseThrow().reason())
                .startsWith("Marked PQC-ready by you; not independently verified").contains("trust me");
    }

    private static LibraryStatus rated(OverrideEvidence evidence, String mlKem) {
        var fork = List.of(new Override("acme/crypto", OverrideStatus.PQC_READY, null, null, null, mlKem, null, null, null, evidence));
        return CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@3.0", null, null, CATALOG, fork).orElseThrow().status();
    }

    private static Override verified(String name, String mlKem, String hybrid, String note) {
        return new Override(name, OverrideStatus.PQC_READY, note, null, null, mlKem, null, null, hybrid, new OverrideEvidence(
                "https://example.test/fork", "ML-KEM-768 encapsulation", LocalDate.of(2026, 12, 20), null, ConditionStatus.NOT_APPLICABLE));
    }

    @Test
    void aSignatureOnlyLibraryReportsItsSignaturesWithoutKeyExchange() {
        var signer = new Entry("signer", "Signer", "maven", "acme/signer", null, "signer", VersionScheme.SEMVER, null, "2.0", null, null, true,
                "https://example.test/signer", LocalDate.of(2026, 12, 20), 1, null);
        var rated = CryptoLibraryCatalogService.assess("pkg:maven/acme/signer@2.1", null, null, List.of(signer), List.of()).orElseThrow();
        assertThat(rated.status()).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(rated.reason()).contains("ML-DSA from 2.0").contains("no post-quantum key exchange");
    }

    @Test
    void catalogValidationNamesEveryProblem() {
        assertThatCode(() -> CryptoLibraryCatalogService.validate(CATALOG)).doesNotThrowAnyException();
        var bad = List.of(
                entry("Bad Key", "maven", "x", VersionScheme.SEMVER, null, null, true),
                entry("dup", "maven", "a/b", VersionScheme.SEMVER, null, null, true),
                entry("dup", "maven", "a/b", VersionScheme.SEMVER, null, null, true),
                new Entry("nosource", "No source", null, null, null, null, VersionScheme.SEMVER, "1", null, null, null, false,
                        "http://insecure.test", LocalDate.now().plusDays(5), 1, null));
        assertThatThrownBy(() -> CryptoLibraryCatalogService.validate(bad))
                .hasMessageContaining("Library key 'Bad Key'")
                .hasMessageContaining("Library key dup appears twice")
                .hasMessageContaining("package maven/a/b is already listed")
                .hasMessageContaining("nosource: give a purl or a CPE product")
                .hasMessageContaining("nosource: a library without PQC support lists no minimum versions")
                .hasMessageContaining("nosource: the source must be an https URL")
                .hasMessageContaining("nosource: the review date");
    }

    private static CryptoLibraryCatalogService.Assessment assess(String purl, String version) {
        return CryptoLibraryCatalogService.assess(purl, null, version, CATALOG, List.of()).orElseThrow();
    }

    private static Entry library(String mlKem, String mlDsa, CryptoLibraryCatalogService.Capabilities capabilities) {
        return new Entry("lib", "Lib", "maven", "acme/lib", null, null, VersionScheme.SEMVER, mlKem, mlDsa, null, null, true,
                "https://example.test/lib", LocalDate.of(2026, 12, 20), 1, null, null, capabilities);
    }

    private static CryptoLibraryCatalogService.Capabilities can(CryptoLibraryCatalogService.FunctionSupport key,
            CryptoLibraryCatalogService.FunctionSupport sign, String sets, String condition, ConditionStatus status, String evidence) {
        return new CryptoLibraryCatalogService.Capabilities(key, sign, sets, condition, status, evidence);
    }

    private static CryptoLibraryCatalogService.Use use(com.prototype.vulnwatch.domain.CbomCryptoFunctionClass function, String name) {
        return new CryptoLibraryCatalogService.Use(function, name);
    }

    private static CryptoLibraryCatalogService.Assessment used(Entry entry, String version, CryptoLibraryCatalogService.Use... uses) {
        var catalog = List.of(entry);
        return CryptoLibraryCatalogService.forUse(CryptoLibraryCatalogService.assess("pkg:maven/acme/lib@" + version, null, null, catalog, List.of())
                .orElseThrow(), List.of(uses), catalog);
    }

    private static final com.prototype.vulnwatch.domain.CbomCryptoFunctionClass KEY = com.prototype.vulnwatch.domain.CbomCryptoFunctionClass.KEY_ESTABLISHMENT;
    private static final com.prototype.vulnwatch.domain.CbomCryptoFunctionClass SIGN = com.prototype.vulnwatch.domain.CbomCryptoFunctionClass.SIGNATURE;

    @Test
    void keyExchangeSupportDoesNotAnswerForSignatures() {
        Entry later = library("1.0", "2.0", null);
        assertThat(used(later, "1.5").status()).isEqualTo(LibraryStatus.OK);
        assertThat(used(later, "1.5", use(KEY, "ML-KEM-768")).status()).isEqualTo(LibraryStatus.OK);
        var signing = used(later, "1.5", use(KEY, "ML-KEM-768"), use(SIGN, "ML-DSA-65"));
        assertThat(signing.status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(signing.reason()).contains("2.0").contains("ML-DSA");
        assertThat(signing.usedFor()).containsExactly("KEY_ESTABLISHMENT", "SIGNATURE");
        assertThat(used(later, "2.0", use(SIGN, "ML-DSA-65")).status()).isEqualTo(LibraryStatus.OK);
        // No recorded first version means unknown; only a reviewed "no" means unsupported.
        assertThat(used(library("1.0", null, null), "9.0", use(SIGN, "ML-DSA-65")).status()).isEqualTo(LibraryStatus.UNKNOWN);
        var none = can(CryptoLibraryCatalogService.FunctionSupport.SUPPORTED, CryptoLibraryCatalogService.FunctionSupport.UNSUPPORTED, null, null, ConditionStatus.NOT_APPLICABLE, null);
        assertThat(used(library("1.0", null, none), "9.0", use(SIGN, "Ed25519")).status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        var notApplicable = can(CryptoLibraryCatalogService.FunctionSupport.SUPPORTED, CryptoLibraryCatalogService.FunctionSupport.NOT_APPLICABLE, null, null, ConditionStatus.NOT_APPLICABLE, null);
        assertThat(used(library("1.0", null, notApplicable), "9.0").signature()).isNull();
        assertThat(used(library("1.0", null, notApplicable), "9.0", use(SIGN, "Ed25519")).status()).isEqualTo(LibraryStatus.UNKNOWN);
    }

    @Test
    void aSignatureOnlyLibraryIsReadyForSignaturesOnly() {
        Entry signer = library(null, "1.0", null);
        assertThat(used(signer, "1.2").status()).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(used(signer, "1.2", use(SIGN, "ML-DSA-65")).status()).isEqualTo(LibraryStatus.OK);
        assertThat(used(signer, "1.2", use(KEY, "ML-KEM-768")).status()).isEqualTo(LibraryStatus.UNKNOWN);
        var evidence = new OverrideEvidence("https://example.test/fork", "ML-DSA-65 signing", LocalDate.of(2026, 12, 20), null, ConditionStatus.NOT_APPLICABLE);
        var fork = List.of(new Override("acme/fork", OverrideStatus.PQC_READY, null, null, null, null, "1.0", null, null, evidence));
        var assessed = CryptoLibraryCatalogService.assess("pkg:maven/acme/fork@1.1", null, null, List.of(), fork).orElseThrow();
        assertThat(assessed.status()).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(CryptoLibraryCatalogService.forUse(assessed, List.of(use(SIGN, "ML-DSA-65")), List.of()).status()).isEqualTo(LibraryStatus.OK);
        assertThat(CryptoLibraryCatalogService.forUse(assessed, List.of(use(KEY, "ML-KEM-768")), List.of()).status()).isEqualTo(LibraryStatus.UNKNOWN);
    }

    @Test
    void anOpenBuildConditionOrAnUnlistedParameterSetIsNotSupport() {
        var supported = CryptoLibraryCatalogService.FunctionSupport.SUPPORTED;
        for (ConditionStatus open : List.of(ConditionStatus.UNKNOWN, ConditionStatus.NOT_MET)) {
            var library = library("1.0", "1.0", can(supported, supported, null, "Needs the provider", open, null));
            assertThat(used(library, "1.0").status()).isEqualTo(LibraryStatus.UNKNOWN);
            assertThat(used(library, "1.0").reason()).contains("Needs the provider");
            assertThat(used(library, "1.0", use(SIGN, "ML-DSA-65")).status()).isEqualTo(LibraryStatus.UNKNOWN);
            assertThat(used(library, "0.9").status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        }
        assertThat(used(library("1.0", "1.0", can(supported, supported, null, "Needs the provider", ConditionStatus.MET, "Bundled")), "1.0").status())
                .isEqualTo(LibraryStatus.OK);
        var limited = library("1.0", "1.0", can(supported, supported, "ML-DSA-44, SLH-DSA-SHA2-128s", null, ConditionStatus.NOT_APPLICABLE, null));
        assertThat(used(limited, "1.0", use(SIGN, "ML-DSA-44")).status()).isEqualTo(LibraryStatus.OK);
        assertThat(used(limited, "1.0", use(SIGN, "ML-DSA-87")).status()).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(used(limited, "1.0", use(SIGN, "SLH-DSA-SHAKE-128s")).status()).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(used(limited, "1.0", use(KEY, "ML-KEM-1024")).status()).as("no ML-KEM limit is recorded").isEqualTo(LibraryStatus.OK);
        assertThat(used(limited, "1.0", use(SIGN, "Ed25519")).status()).isEqualTo(LibraryStatus.OK);
    }

    @Test
    void slhDsaIsJudgedByItsOwnFirstVersion() {
        Entry later = new Entry("lib", "Lib", "maven", "acme/lib", null, null, VersionScheme.SEMVER, "1.0", "1.0", "1.2", null, true,
                "https://example.test/lib", LocalDate.of(2026, 12, 20), 1, null);
        assertThat(used(later, "1.1", use(SIGN, "ML-DSA-65")).status()).isEqualTo(LibraryStatus.OK);
        assertThat(used(later, "1.1", use(SIGN, "ML-DSA-65"), use(SIGN, "SLH-DSA-SHA2-128s")).status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(used(later, "1.2", use(SIGN, "SLH-DSA-SHA2-128s")).status()).isEqualTo(LibraryStatus.OK);
        assertThat(used(library("1.0", "1.0", null), "1.0", use(SIGN, "SLH-DSA-SHA2-128s")).status()).isEqualTo(LibraryStatus.UNKNOWN);
    }

    @Test
    void aLibraryWithoutKeyExchangeIsJudgedOnItsSignatures() {
        var signer = can(CryptoLibraryCatalogService.FunctionSupport.NOT_APPLICABLE, CryptoLibraryCatalogService.FunctionSupport.SUPPORTED, null,
                null, ConditionStatus.NOT_APPLICABLE, null);
        assertThat(used(library(null, "1.0", signer), "1.0").status()).isEqualTo(LibraryStatus.OK);
        assertThat(used(library(null, "1.0", signer), "0.9").status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(used(library(null, "1.0", signer), "1.0", use(KEY, "ML-KEM-768")).status()).isEqualTo(LibraryStatus.UNKNOWN);
    }

    @Test
    void capabilitiesMustAgreeWithTheVersionsAndTheirCondition() {
        var supported = CryptoLibraryCatalogService.FunctionSupport.SUPPORTED;
        var unknown = CryptoLibraryCatalogService.FunctionSupport.UNKNOWN;
        assertThatThrownBy(() -> CryptoLibraryCatalogService.validate(List.of(library("1.0", "1.0", can(unknown, unknown, null, null, ConditionStatus.NOT_APPLICABLE, null)))))
                .hasMessageContaining("needs key-exchange support").hasMessageContaining("needs signature support");
        assertThatThrownBy(() -> CryptoLibraryCatalogService.validate(List.of(library("1.0", null, can(supported, unknown, null, "Option", ConditionStatus.MET, null)))))
                .hasMessageContaining("needs its evidence");
        assertThatThrownBy(() -> CryptoLibraryCatalogService.validate(List.of(library("1.0", null, can(supported, unknown, null, null, ConditionStatus.UNKNOWN, null)))))
                .hasMessageContaining("build condition and its status");
        assertThatCode(() -> CryptoLibraryCatalogService.validate(List.of(library("1.0", null, null)))).doesNotThrowAnyException();
    }

    @Test
    void anotherVendorsJdkIsNotRatedAsOpenJdk() {
        var jdk = List.of(new Entry("openjdk", "OpenJDK", "generic", "openjdk", "oracle", "openjdk", VersionScheme.SEMVER, "24", "24", null, "27", true,
                "https://openjdk.org/jeps/496", LocalDate.of(2026, 12, 20), 1, null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:generic/openjdk@24.0.1", null, null, jdk, List.of())).isPresent();
        for (String other : List.of("pkg:generic/oracle-jdk@24.0.1", "pkg:generic/temurin@24.0.1", "pkg:generic/azul/zulu@24.0.1")) {
            assertThat(CryptoLibraryCatalogService.assess(other, null, null, jdk, List.of())).as(other).isEmpty();
        }
    }
}
