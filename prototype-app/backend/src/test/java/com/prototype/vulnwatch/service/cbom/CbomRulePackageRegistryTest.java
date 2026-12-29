package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.DefaultResourceLoader;

class CbomRulePackageRegistryTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-11-03T00:00:00Z");

    private CbomRulePackageRegistry registry(String index, String overrides) {
        return new CbomRulePackageRegistry(MAPPER, new DefaultResourceLoader(), "classpath:cbom-rules-test/" + index, overrides);
    }

    @Test
    void packagedBaselineIsPackageTwoWithItsIdentityTableAndSeverityMatrix() {
        var production = new CbomRulePackageRegistry(MAPPER, "classpath:cbom-rules/index.json", "");
        assertThat(production.all()).extracting(CbomRulePackageRegistry.RulePackage::version).containsExactly("2.0.0", "2.1.0", "2.2.0", "2.3.0");
        assertThat(production.generalDefault("scoutgrid-baseline", Instant.parse("2027-01-01T00:00:00Z")).orElseThrow().version()).isEqualTo("2.3.0");
        var baseline = production.find("scoutgrid-baseline", "2.2.0").orElseThrow();
        assertThat(baseline.rules()).isEqualTo(production.find("scoutgrid-baseline", "2.0.0").orElseThrow().rules());
        assertThat(baseline.evaluatorMajor()).isEqualTo(2);
        assertThat(baseline.stage()).isEqualTo(CbomRulePackageRegistry.Stage.GENERAL);
        assertThat(baseline.mandatoryRuleIds()).contains("CBOM-WEAK-ALGORITHM", "CBOM-WEAK-KEY", "CBOM-QUANTUM-VULNERABLE")
                .doesNotContain("CBOM-CERT-EXPIRING", "CBOM-PQC-TRANSITION");
        assertThat(baseline.defaults()).containsEntry("minimumRsaBits", 2048).containsEntry("certificateExpiryWarningDays", 90);
        assertThat(baseline.rules()).hasSize(12).allSatisfy(rule -> {
            assertThat(rule.mode()).isIn("mandatory", "optional");
            assertThat(rule.title()).isNotBlank();
            assertThat(rule.severity()).isIn("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO");
            assertThat(rule.condition()).isNotBlank();
            assertThat(rule.recommendation()).isNotBlank();
        });
        assertThat(baseline.identity().entries()).hasSizeGreaterThan(30);
        assertThat(baseline.severity("CBOM-QUANTUM-VULNERABLE", CbomCryptoFunctionClass.KEY_ESTABLISHMENT)).isEqualTo("HIGH");
        assertThat(baseline.severity("CBOM-QUANTUM-VULNERABLE", CbomCryptoFunctionClass.SIGNATURE)).isEqualTo("MEDIUM");
        assertThat(baseline.severity("CBOM-WEAK-KEY", CbomCryptoFunctionClass.SIGNATURE)).isEqualTo("HIGH");
        assertThat(baseline.severity("CBOM-WEAK-KEY", null)).isEqualTo("HIGH");
    }

    @Test
    void digestCoversTheIdentityTableAndSeverityMatrix() {
        var baseline = new CbomRulePackageRegistry(MAPPER, "classpath:cbom-rules/index.json", "")
                .find("scoutgrid-baseline", "2.0.0").orElseThrow();
        String full = baseline.digest();
        String rulesOnly = CbomRulePackageRegistry.digest(baseline.rules(), Map.of(), CbomAlgorithmIdentity.EMPTY);
        String noMatrix = CbomRulePackageRegistry.digest(baseline.rules(), Map.of(), baseline.identity());
        assertThat(full).isNotEqualTo(rulesOnly).isNotEqualTo(noMatrix);
        assertThat(CbomRulePackageRegistry.digest(baseline.rules(), baseline.severityMatrix(), baseline.identity())).isEqualTo(full);
    }

    @Test
    void releasedPackagesKeepTheirPinnedDigestsAndFormatTwoCoversEligibilityAndEvaluator() {
        var production = new CbomRulePackageRegistry(MAPPER, "classpath:cbom-rules/index.json", "");
        assertThat(production.find("scoutgrid-baseline", "2.0.0").orElseThrow().digest())
                .isEqualTo("sha256:54323e1880d035297d7af5ab65d3ed0fd3110677d0496b8c1d8b63e36ca1b368");
        assertThat(production.find("scoutgrid-baseline", "2.1.0").orElseThrow().digest())
                .isEqualTo("sha256:a5742a8e45933bd9bf9cf1f73a38fbf8c15a9b48a315d33db91bea9e433afdb0");
        var current = production.find("scoutgrid-baseline", "2.2.0").orElseThrow();
        assertThat(current.digest()).isEqualTo("sha256:2cf60195cfe4859d7e66788e6d7fffc62963c6456a736b6968b201cc3d7f26b1");
        assertThat(digest(current, current.eligibility(), "2.1")).isEqualTo(current.digest());
        assertThat(digest(current, current.eligibility(), "2.2")).isNotEqualTo(current.digest());
        var nist = current.eligibility().profile("NIST-IR-8547");
        var changed = new CbomPqcEligibility("NIST-IR-8547", Map.of("NIST-IR-8547", new CbomPqcEligibility.Profile(nist.id(), nist.name(),
                nist.authority(), nist.accepted().subList(1, nist.accepted().size()), nist.reasons())));
        assertThat(digest(current, changed, "2.1")).isNotEqualTo(current.digest());
    }

    private static String digest(CbomRulePackageRegistry.RulePackage pkg, CbomPqcEligibility eligibility, String evaluator) {
        return CbomRulePackageRegistry.digest(pkg.rules(), pkg.severityMatrix(), pkg.identity(), eligibility, evaluator);
    }

    @Test
    void resolvesNewestGeneralDefaultAndRolloutTarget() {
        var registry = registry("index.json", "");
        assertThat(registry.newest("test-pack").orElseThrow().version()).isEqualTo("1.3.0");
        assertThat(registry.generalDefault("test-pack", NOW).orElseThrow().version()).isEqualTo("1.2.0");
        assertThat(registry.oldest("test-pack").orElseThrow().version()).isEqualTo("1.0.0");
        assertThat(registry.find("test-pack", "1.0.0").orElseThrow().retired(NOW)).isTrue();
    }

    @Test
    void appliesReleaseStageOverridesAndRejectsUnknownOnes() {
        var registry = registry("index.json", "test-pack@1.3.0=general");
        assertThat(registry.find("test-pack", "1.3.0").orElseThrow().stage()).isEqualTo(CbomRulePackageRegistry.Stage.GENERAL);
        assertThat(registry.generalDefault("test-pack", NOW).orElseThrow().version()).isEqualTo("1.3.0");
        assertThatThrownBy(() -> registry("index.json", "test-pack@9.9.9=CANARY"))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("unknown package");
    }

    @Test
    void rejectsTamperedDigestsAndInsufficientDeprecationNotice() {
        assertThatThrownBy(() -> registry("index-bad-digest.json", ""))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("digest mismatch");
        assertThatThrownBy(() -> registry("index-short-notice.json", ""))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("90 days");
    }

    @Test
    void comparesSemanticVersionsNumerically() {
        assertThat(CbomRulePackageRegistry.compareVersions("1.10.0", "1.9.9")).isPositive();
        assertThat(CbomRulePackageRegistry.compareVersions("2.0.0", "2.0.0")).isZero();
    }
}
