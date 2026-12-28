package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.Evidence;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.Readiness;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.State;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.Assessment;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService.LibraryStatus;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class CbomApplicationReadinessServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-20T00:00:00Z");
    private static final PqcPolicyProfileService.Profile NIST = new PqcPolicyProfileService.Profile("NIST-IR-8547", "NIST", 1,
            "https://example.invalid", "", Map.of(), 2048, 10, false);
    private static final Assessment OPENSSL_OLD = new Assessment("OpenSSL", "3.0.13", LibraryStatus.UPGRADE_NEEDED,
            "OpenSSL 3.0.13 has no ML-KEM; upgrade to 3.5.0.", "3.5.0", "openssl");
    private static final Assessment OPENSSL_NEW = new Assessment("OpenSSL", "3.5.0", LibraryStatus.OK, "ok", "3.5.0", "openssl");

    private static Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts(Object... triples) {
        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts = new EnumMap<>(CbomCryptoFunctionClass.class);
        for (int i = 0; i < triples.length; i += 3) {
            counts.computeIfAbsent((CbomCryptoFunctionClass) triples[i], key -> new EnumMap<>(CbomQuantumClass.class))
                    .put((CbomQuantumClass) triples[i + 1], (Integer) triples[i + 2]);
        }
        return counts;
    }

    private static Evidence evidence(Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts, boolean sensitive,
                                     Integer secrecy, List<Assessment> libraries, Set<String> cbomLibraries, int ageDays) {
        return new Evidence(List.of(UUID.randomUUID()), NOW.minus(ageDays, ChronoUnit.DAYS), counts, sensitive, secrecy,
                libraries, cbomLibraries, LocalDate.parse("2030-12-31"));
    }

    @Test
    void unassessedCbomLibraryBlocksReadyAndReducesCompleteness() {
        var library = new Assessment("Uncatalogued crypto", "1.2.3", LibraryStatus.UNKNOWN,
                "No catalog assessment is available.", null, "uncatalogued");
        var input = new Evidence(List.of(UUID.randomUUID()), NOW, counts(
                CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, 1),
                false, null, List.of(), Set.of("uncatalogued"), null, List.of(library));
        Readiness result = CbomApplicationReadinessService.decide(input, NIST, 90, NOW);
        assertThat(result.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        assertThat(result.libraryStatus()).isEqualTo(LibraryStatus.UNKNOWN);
        assertThat(result.completeness()).isEqualTo(50);
        assertThat(result.confidence()).isEqualTo(75);
        assertThat(result.libraries()).containsExactly(library);
        assertThat(result.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                .containsExactly("UNASSESSED_CRYPTO_LIBRARY");
    }

    @Test
    void algorithmsALibraryOnlyProvidesDoNotMakeAnApplicationReady() {
        for (int unused : new int[] {22, 21}) {
            var input = new Evidence(List.of(UUID.randomUUID()), NOW, counts(
                    CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 3,
                    CbomCryptoFunctionClass.SIGNATURE, CbomQuantumClass.PQC, 19),
                    false, null, List.of(), Set.of(), null, List.of(), List.of(), unused);
            Readiness result = CbomApplicationReadinessService.decide(input, NIST, 90, NOW);
            assertThat(result.state()).isEqualTo(unused == 22 ? State.INSUFFICIENT_EVIDENCE : State.PQC_READY);
            assertThat(result.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                    .isEqualTo(unused == 22 ? List.of("CAPABILITY_ONLY_EVIDENCE") : List.of());
        }
    }

    @Test
    void assetsTheApplicationDoesNotUseNeitherAddRiskNorCountAsAnAlternative() {
        var all = counts(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 2,
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.HYBRID, 1);
        var oneUnused = counts(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 1,
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.HYBRID, 1);
        Readiness classicalInUse = decideWith(all, oneUnused, 0, List.of());
        assertThat(classicalInUse.state()).isEqualTo(State.QUANTUM_VULNERABLE);
        assertThat(classicalInUse.vulnerableKeyEstablishment()).isEqualTo(1);
        var classicalUnused = counts(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 2);
        assertThat(decideWith(all, classicalUnused, 0, List.of()).state()).isEqualTo(State.PQC_READY);
    }

    @Test
    void preStandardAlgorithmsAreStillInTransition() {
        Readiness result = decideWith(counts(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 1), Map.of(), 1, List.of());
        assertThat(result.state()).isEqualTo(State.IN_TRANSITION);
        assertThat(result.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind).containsExactly("PRE_STANDARD_PQC");
    }

    @Test
    void unknownAssetsAreNamedInTheirBlocker() {
        Readiness result = decideWith(counts(CbomCryptoFunctionClass.OTHER, CbomQuantumClass.UNKNOWN, 1), Map.of(), 0, List.of("NATIVEPRNG"));
        assertThat(result.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        assertThat(result.blockers().get(0).detail()).contains("(NATIVEPRNG)");
    }

    @Test
    void aCbomThatNamesNoLibrarySaysCoverageCannotBeChecked() {
        for (Set<String> named : List.of(Set.<String>of(), Set.of("liboqs"))) {
            Readiness result = CbomApplicationReadinessService.decide(new Evidence(List.of(UUID.randomUUID()), NOW,
                    counts(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 1), false, null, List.of(OPENSSL_NEW),
                    named, null), NIST, 90, NOW);
            assertThat(result.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
            assertThat(result.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                    .containsExactly(named.isEmpty() ? "LIBRARY_COVERAGE_UNKNOWN" : "INCOMPLETE_LIBRARY_COVERAGE");
            assertThat(result.blockers().get(0).detail()).contains("OpenSSL");
        }
    }

    private static Readiness decideWith(Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts,
            Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> notUsed, int preStandard, List<String> unknown) {
        return CbomApplicationReadinessService.decide(new Evidence(List.of(UUID.randomUUID()), NOW, counts, false, null, List.of(),
                Set.of(), null, List.of(), List.of(), 0, notUsed, preStandard, unknown), NIST, 90, NOW);
    }

    @Test
    void anUnassessedSbomLibraryBlocksReadyEvenWhenTheCbomDoesNotMentionIt() {
        var library = new Assessment("cryptography", "51.0.0", LibraryStatus.UNKNOWN, "Not assessed.", null, "cryptography");
        var input = new Evidence(List.of(UUID.randomUUID()), NOW, counts(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 2),
                false, null, List.of(), Set.of(), null, List.of(), List.of(library));
        Readiness result = CbomApplicationReadinessService.decide(input, NIST, 90, NOW);
        assertThat(result.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        assertThat(result.libraries()).containsExactly(library);
        assertThat(result.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                .containsExactly("UNASSESSED_CRYPTO_LIBRARY");
        // The same library in both documents is one blocker.
        var both = new Evidence(List.of(UUID.randomUUID()), NOW, counts(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 2),
                false, null, List.of(), Set.of("cryptography"), null, List.of(library), List.of(library));
        assertThat(CbomApplicationReadinessService.decide(both, NIST, 90, NOW).blockers()).hasSize(1);
        var withoutCbom = new Evidence(List.of(), null, Map.of(), false, null, List.of(), Set.of(), null, List.of(), List.of(library));
        assertThat(CbomApplicationReadinessService.decide(withoutCbom, NIST, 90, NOW).noEvidenceReason())
                .isEqualTo("CRYPTO_LIBRARIES_WITHOUT_CBOM");
    }

    @Test
    void assessedLibrariesAreDeduplicatedAndLibraryCapabilityAloneIsNotUsageEvidence() {
        var input = new Evidence(List.of(UUID.randomUUID()), NOW, counts(
                CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, 1),
                false, null, List.of(OPENSSL_NEW), Set.of("openssl"), null, List.of(OPENSSL_NEW));
        Readiness result = CbomApplicationReadinessService.decide(input, NIST, 90, NOW);
        assertThat(result.state()).isEqualTo(State.PQC_READY);
        assertThat(result.libraries()).hasSize(1);
        assertThat(result.completeness()).isEqualTo(100);
        var libraryOnly = new Evidence(List.of(UUID.randomUUID()), NOW, Map.of(), false, null,
                List.of(), Set.of("openssl"), null, List.of(OPENSSL_NEW));
        assertThat(CbomApplicationReadinessService.decide(libraryOnly, NIST, 90, NOW).state())
                .isEqualTo(State.INSUFFICIENT_EVIDENCE);
    }

    @Test
    void aCbomLibraryWithUnknownVersionOrUpgradeRequirementCannotProduceReady() {
        for (LibraryStatus status : List.of(LibraryStatus.UNKNOWN, LibraryStatus.UPGRADE_NEEDED)) {
            var input = new Evidence(List.of(UUID.randomUUID()), NOW, counts(
                    CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, 1), false, null,
                    List.of(), Set.of("openssl"), null,
                    List.of(new Assessment("OpenSSL", null, status, "Assessment incomplete.", null, "openssl")));
            assertThat(CbomApplicationReadinessService.decide(input, NIST, 90, NOW).state())
                    .isEqualTo(State.INSUFFICIENT_EVIDENCE);
        }
    }

    @Test
    void anApplicationWithoutACbomHasNoEvidenceAndSaysWhetherItIsCryptoBlind() {
        Readiness none = CbomApplicationReadinessService.decide(new Evidence(List.of(), null, Map.of(), false, null, List.of(),
                Set.of(), null), NIST, 90, NOW);
        assertThat(none.state()).isEqualTo(State.NO_CRYPTO_EVIDENCE);
        assertThat(none.noEvidenceReason()).isEqualTo("NO_CBOM");
        assertThat(none.libraryStatusName()).isEqualTo("NONE");

        Readiness blind = CbomApplicationReadinessService.decide(new Evidence(List.of(), null, Map.of(), false, null,
                List.of(OPENSSL_OLD), Set.of(), null), NIST, 90, NOW);
        assertThat(blind.noEvidenceReason()).isEqualTo("CRYPTO_LIBRARIES_WITHOUT_CBOM");
        assertThat(blind.libraryStatus()).isEqualTo(LibraryStatus.UPGRADE_NEEDED);
        assertThat(blind.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind).containsExactly("LIBRARY_UPGRADE_NEEDED");
    }

    @Test
    void vulnerableKeyEstablishmentWithoutAnAlternativeIsQuantumVulnerableAndWithOneIsInTransition() {
        Readiness vulnerable = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 2,
                CbomCryptoFunctionClass.ENCRYPTION, CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, 3), false, null, List.of(), Set.of(), 1),
                NIST, 90, NOW);
        assertThat(vulnerable.state()).isEqualTo(State.QUANTUM_VULNERABLE);
        assertThat(vulnerable.vulnerableKeyEstablishment()).isEqualTo(2);
        assertThat(vulnerable.blockers().get(0).detail()).contains("no post-quantum alternative");

        Readiness transition = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 2,
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.HYBRID, 1), false, null, List.of(), Set.of(), 1),
                NIST, 90, NOW);
        assertThat(transition.state()).isEqualTo(State.IN_TRANSITION);
    }

    @Test
    void aWeakAlgorithmIsClassicallyWeakAndOnlyPqcOrSymmetricIsReady() {
        assertThat(CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.CLASSICALLY_WEAK, 1,
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 1), false, null, List.of(), Set.of(), 1),
                NIST, 90, NOW).state()).isEqualTo(State.CLASSICALLY_WEAK);
        Readiness ready = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 1,
                CbomCryptoFunctionClass.SIGNATURE, CbomQuantumClass.PQC, 1,
                CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, 2), false, null, List.of(), Set.of(), 1),
                NIST, 90, NOW);
        assertThat(ready.state()).isEqualTo(State.PQC_READY);
        assertThat(ready.blockers()).isEmpty();
        assertThat(ready.confidence()).isEqualTo(100);
    }

    @Test
    void mixedClassicalAndQuantumWeaknessRetainsBothReasonsAndNeverBecomesReady() {
        for (CbomQuantumClass alternative : java.util.List.of(CbomQuantumClass.PQC, CbomQuantumClass.UNKNOWN)) {
            Readiness result = CbomApplicationReadinessService.decide(evidence(counts(
                    CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.CLASSICALLY_WEAK, 1,
                    CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 1,
                    CbomCryptoFunctionClass.KEY_ESTABLISHMENT, alternative, 1), false, null, List.of(), Set.of(), 1),
                    NIST, 90, NOW);
            assertThat(result.state()).isEqualTo(State.QUANTUM_VULNERABLE);
            assertThat(result.weakAlgorithms()).isEqualTo(1);
            assertThat(result.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                    .contains("WEAK_ALGORITHM", "VULNERABLE_KEY_ESTABLISHMENT");
        }
    }

    @Test
    void confidenceDropsWithUnknownAssetsStaleEvidenceAndUnexplainedLibraries() {
        Readiness readiness = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 1,
                CbomCryptoFunctionClass.OTHER, CbomQuantumClass.UNKNOWN, 1), false, null, List.of(OPENSSL_NEW), Set.of(), 135),
                NIST, 90, NOW);
        assertThat(readiness.completeness()).isEqualTo(50);
        assertThat(readiness.freshnessDays()).isEqualTo(135);
        assertThat(readiness.coverage()).isZero();
        // 0.5*50 + 30*(1 - 45/90) + 0.2*0 = 40
        assertThat(readiness.confidence()).isEqualTo(40);
        assertThat(readiness.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind).contains("STALE_EVIDENCE");

        Readiness explained = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 1), false, null, List.of(OPENSSL_NEW),
                Set.of("openssl"), 0), NIST, 90, NOW);
        assertThat(explained.coverage()).isEqualTo(100);
        assertThat(explained.libraryStatusName()).isEqualTo("OK");
    }

    @Test
    void unknownOrEmptyEvidenceCannotProduceAReadyResult() {
        Readiness partial = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.OTHER, CbomQuantumClass.UNKNOWN, 2,
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.UNKNOWN, 2,
                CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, 1),
                false, null, List.of(), Set.of(), 8), NIST, 90, NOW);
        assertThat(partial.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        assertThat(partial.completeness()).isEqualTo(20);
        assertThat(partial.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                .containsExactly("UNKNOWN_CRYPTO_CLASSIFICATIONS");
        assertThat(partial.blockers().get(0).detail()).contains("4 of 5");
        Readiness empty = CbomApplicationReadinessService.decide(evidence(Map.of(), false, null,
                List.of(), Set.of(), 0), NIST, 90, NOW);
        assertThat(empty.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        assertThat(empty.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                .contains("EMPTY_CRYPTO_EVIDENCE");
    }

    @Test
    void incompleteEvidenceDoesNotHideExistingVulnerabilityResults() {
        Readiness result = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 1,
                CbomCryptoFunctionClass.OTHER, CbomQuantumClass.UNKNOWN, 1),
                false, null, List.of(), Set.of(), 0), NIST, 90, NOW);
        assertThat(result.state()).isEqualTo(State.QUANTUM_VULNERABLE);
        assertThat(result.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                .contains("UNKNOWN_CRYPTO_CLASSIFICATIONS");
    }

    @Test
    void staleEvidenceAndUncoveredLibrariesCannotProduceAReadyResult() {
        Readiness stale = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, 1),
                false, null, List.of(), Set.of(), 100), NIST, 90, NOW);
        assertThat(stale.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        Readiness uncovered = CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, 1),
                false, null, List.of(OPENSSL_NEW), Set.of(), 0), NIST, 90, NOW);
        assertThat(uncovered.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        assertThat(uncovered.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                .contains("LIBRARY_COVERAGE_UNKNOWN");
    }

    @Test
    void harvestNowDecryptLaterNeedsVulnerableKeyEstablishmentAndLongLivedOrSensitiveData() {
        var ke = counts(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 1);
        assertThat(CbomApplicationReadinessService.decide(evidence(ke, false, 12, List.of(), Set.of(), 1), NIST, 90, NOW).hndlExposed()).isTrue();
        assertThat(CbomApplicationReadinessService.decide(evidence(ke, false, 5, List.of(), Set.of(), 1), NIST, 90, NOW).hndlExposed()).isFalse();
        assertThat(CbomApplicationReadinessService.decide(evidence(ke, true, null, List.of(), Set.of(), 1), NIST, 90, NOW).hndlExposed()).isTrue();
        var signatureOnly = counts(CbomCryptoFunctionClass.SIGNATURE, CbomQuantumClass.QUANTUM_VULNERABLE, 1);
        assertThat(CbomApplicationReadinessService.decide(evidence(signatureOnly, true, 30, List.of(), Set.of(), 1), NIST, 90, NOW)
                .hndlExposed()).isFalse();
    }
    @Test void reviewedUsageSupersedesContextGapButDoesNotHideUnknownCryptoOrMigration() {
        var context = new Assessment("JWS", "0.2.6", LibraryStatus.UNKNOWN, "context", null, "jws");
        var reviewed = new Assessment("JWS", "0.2.6", LibraryStatus.USAGE_ASSESSED, "Classical signing usage", null, "jws");
        var input = new Evidence(List.of(UUID.randomUUID()), NOW, counts(CbomCryptoFunctionClass.SIGNATURE,
                CbomQuantumClass.QUANTUM_VULNERABLE, 1, CbomCryptoFunctionClass.OTHER, CbomQuantumClass.UNKNOWN, 1),
                false, null, List.of(context), Set.of("jws"), null, List.of(reviewed));
        var result = CbomApplicationReadinessService.decide(input, NIST, 90, NOW);
        assertThat(result.libraries()).containsExactly(reviewed);
        assertThat(result.state()).isEqualTo(State.QUANTUM_VULNERABLE);
        assertThat(result.blockers()).extracting(CbomApplicationReadinessService.Blocker::kind)
                .contains("UNKNOWN_CRYPTO_CLASSIFICATIONS", "VULNERABLE_SIGNATURE").doesNotContain("UNASSESSED_CRYPTO_LIBRARY");
        assertThat(result.libraryStatus()).isEqualTo(LibraryStatus.UNKNOWN);
    }

    @Test
    void functionCountsSeparateUsesFromLibraryOffersAndHybridHalves() {
        var all = Map.of(CbomCryptoFunctionClass.KEY_ESTABLISHMENT,
                Map.of(CbomQuantumClass.QUANTUM_VULNERABLE, 1, CbomQuantumClass.PQC, 3, CbomQuantumClass.UNKNOWN, 2));
        var notUsed = Map.of(CbomCryptoFunctionClass.KEY_ESTABLISHMENT,
                Map.of(CbomQuantumClass.QUANTUM_VULNERABLE, 1, CbomQuantumClass.PQC, 1, CbomQuantumClass.UNKNOWN, 1));

        assertThat(CbomApplicationReadinessService.countsJson(all, notUsed))
                .isEqualTo(Map.of("KEY_ESTABLISHMENT", Map.of("PQC", 2, "UNKNOWN", 2, "NOT_COUNTED", 2)));
        assertThat(CbomApplicationReadinessService.countsJson(all, Map.of()).get("KEY_ESTABLISHMENT")).doesNotContainKey("NOT_COUNTED");
    }
}
