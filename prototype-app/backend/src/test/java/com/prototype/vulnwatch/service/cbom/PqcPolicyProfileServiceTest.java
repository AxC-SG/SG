package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import java.time.LocalDate;
import java.util.Map;
import org.junit.jupiter.api.Test;

class PqcPolicyProfileServiceTest {

    private static final PqcPolicyProfileService.Profile NIST = new PqcPolicyProfileService.Profile("NIST-IR-8547",
            "NIST IR 8547", 1, "https://csrc.nist.gov/pubs/ir/8547/ipd", null, Map.of(
            CbomCryptoFunctionClass.KEY_ESTABLISHMENT, deadline("2030-12-31", "2035-12-31"),
            CbomCryptoFunctionClass.SIGNATURE, deadline("2030-12-31", "2035-12-31")), 2048, 10, false);

    private static PqcPolicyProfileService.Deadline deadline(String deprecate, String disallow) {
        return new PqcPolicyProfileService.Deadline(deprecate == null ? null : LocalDate.parse(deprecate),
                disallow == null ? null : LocalDate.parse(disallow));
    }

    @Test
    void stricterOverridesAreAcceptedAndApplied() {
        var overrides = new PqcPolicyProfileService.Overrides(
                Map.of(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, deadline("2028-06-30", null)), 3072, 5);
        assertThatCode(() -> PqcPolicyProfileService.validate(NIST, overrides)).doesNotThrowAnyException();

        var effective = PqcPolicyProfileService.apply(NIST, overrides);
        assertThat(effective.deadlines().get(CbomCryptoFunctionClass.KEY_ESTABLISHMENT))
                .isEqualTo(deadline("2028-06-30", "2035-12-31"));
        assertThat(effective.deadlines().get(CbomCryptoFunctionClass.SIGNATURE)).isEqualTo(deadline("2030-12-31", "2035-12-31"));
        assertThat(effective.minimumClassicalBits()).isEqualTo(3072);
        assertThat(effective.hndlSecrecyYears()).isEqualTo(5);
        assertThat(PqcPolicyProfileService.apply(NIST, PqcPolicyProfileService.Overrides.NONE)).isEqualTo(NIST);
    }

    @Test
    void theStricterValueAppliesWhenALaterProfileVersionOvertakesAStoredOverride() {
        var stored = new PqcPolicyProfileService.Overrides(
                Map.of(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, deadline("2029-06-30", "2032-12-31")), 2560, 8);
        var later = new PqcPolicyProfileService.Profile("NIST-IR-8547", "NIST IR 8547", 2, null, null,
                Map.of(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, deadline("2028-12-31", "2034-12-31")), 3072, 5, false);

        var effective = PqcPolicyProfileService.apply(later, stored);

        assertThat(effective.deadlines()).containsExactly(Map.entry(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, deadline("2028-12-31", "2032-12-31")));
        assertThat(effective.minimumClassicalBits()).isEqualTo(3072);
        assertThat(effective.hndlSecrecyYears()).isEqualTo(5);
    }

    @Test
    void anyLooseningIsRejectedWithEveryProblemNamed() {
        var overrides = new PqcPolicyProfileService.Overrides(Map.of(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, deadline("2031-01-01", "2036-01-01"),
                CbomCryptoFunctionClass.SIGNATURE, deadline("2030-01-01", "2029-01-01"),
                CbomCryptoFunctionClass.ENCRYPTION, deadline("2029-01-01", null)), 1024, 20);

        assertThatThrownBy(() -> PqcPolicyProfileService.validate(NIST, overrides))
                .isInstanceOfSatisfying(PqcPolicyProfileService.InvalidOverrideException.class, error -> assertThat(error.problems())
                        .hasSize(6)
                        .anySatisfy(problem -> assertThat(problem).startsWith("KEY_ESTABLISHMENT: deprecation 2031-01-01 is later"))
                        .anySatisfy(problem -> assertThat(problem).startsWith("KEY_ESTABLISHMENT: disallow 2036-01-01 is later"))
                        .anySatisfy(problem -> assertThat(problem).contains("disallow date cannot be before the deprecation date"))
                        .anySatisfy(problem -> assertThat(problem).contains("sets no deadline for this function"))
                        .anySatisfy(problem -> assertThat(problem).contains("Minimum key size 1024 is below"))
                        .anySatisfy(problem -> assertThat(problem).contains("threshold of 20 years is longer")));
    }

    @Test
    void aCustomProfileAcceptsDeadlinesForFunctionsItLeavesOpen() {
        var custom = new PqcPolicyProfileService.Profile("CUSTOM", "Custom", 1, null, null, Map.of(), 2048, 10, true);
        var overrides = new PqcPolicyProfileService.Overrides(
                Map.of(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, deadline("2029-12-31", "2032-12-31")), null, null);
        assertThatCode(() -> PqcPolicyProfileService.validate(custom, overrides)).doesNotThrowAnyException();
        assertThat(PqcPolicyProfileService.apply(custom, overrides).deadlines())
                .containsEntry(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, deadline("2029-12-31", "2032-12-31"));
        assertThatThrownBy(() -> PqcPolicyProfileService.validate(custom,
                new PqcPolicyProfileService.Overrides(Map.of(), 20_000, -1)))
                .hasMessageContaining("cannot exceed 16384").hasMessageContaining("cannot be negative");
    }
}
