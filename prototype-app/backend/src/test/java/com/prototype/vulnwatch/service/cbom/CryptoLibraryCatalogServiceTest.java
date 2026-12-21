package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.Entry;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.LibraryStatus;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.Override;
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
        assertThat(sodium.reason()).contains("no post-quantum algorithms");
        assertThat(CryptoLibraryCatalogService.assess("pkg:npm/left-pad@1.0.0", null, null, CATALOG, List.of())).isEmpty();
        assertThat(CryptoLibraryCatalogService.assess(null, "Go", "1.24.1", CATALOG, List.of()).orElseThrow().status())
                .isEqualTo(LibraryStatus.OK);
    }

    @Test
    void tenantOverridesWinOverTheCatalog() {
        var ready = List.of(new Override("org.bouncycastle/bcprov-jdk18on", OverrideStatus.PQC_READY, "backported", null, null));
        var assessment = CryptoLibraryCatalogService.assess("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70", null, null, CATALOG, ready);
        assertThat(assessment.orElseThrow().status()).isEqualTo(LibraryStatus.OK);
        assertThat(assessment.orElseThrow().reason()).endsWith(": backported");
        var notCrypto = List.of(new Override("libsodium", OverrideStatus.NOT_CRYPTO, null, null, null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:generic/libsodium@1.0.20", null, null, CATALOG, notCrypto)).isEmpty();
        var fork = List.of(new Override("acme/crypto", OverrideStatus.UPGRADE_NEEDED, null, null, null));
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@2", null, null, CATALOG, fork).orElseThrow().status())
                .isEqualTo(LibraryStatus.UPGRADE_NEEDED);
    }

    @Test
    void aVersionedOverrideIsReadyOnlyFromTheTenantsOwnMinimumVersion() {
        var fork = List.of(new Override("acme/crypto", OverrideStatus.PQC_READY, null, null, null, "2.1", null, null, null));
        var below = CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@2.0", null, null, CATALOG, fork).orElseThrow();
        assertThat(below.status()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(below.readyVersion()).isEqualTo("2.1");
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@2.1", null, null, CATALOG, fork).orElseThrow().status())
                .isEqualTo(LibraryStatus.OK);
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto", null, null, CATALOG, fork).orElseThrow().status())
                .isEqualTo(LibraryStatus.UNKNOWN);
        var hybridOnly = List.of(new Override("acme/crypto", OverrideStatus.PQC_READY, null, null, null, null, null, null, "3.0"));
        assertThat(CryptoLibraryCatalogService.assess("pkg:maven/acme/crypto@2.9", null, null, CATALOG, hybridOnly).orElseThrow().status())
                .isEqualTo(LibraryStatus.UPGRADE_NEEDED);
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
}
