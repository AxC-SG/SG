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
    void aWeakAlgorithmIsQuantumVulnerableAndOnlyPqcOrSymmetricIsReady() {
        assertThat(CbomApplicationReadinessService.decide(evidence(counts(
                CbomCryptoFunctionClass.HASH_MAC, CbomQuantumClass.CLASSICALLY_WEAK, 1,
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.PQC, 1), false, null, List.of(), Set.of(), 1),
                NIST, 90, NOW).state()).isEqualTo(State.QUANTUM_VULNERABLE);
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
    void harvestNowDecryptLaterNeedsVulnerableKeyEstablishmentAndLongLivedOrSensitiveData() {
        var ke = counts(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CbomQuantumClass.QUANTUM_VULNERABLE, 1);
        assertThat(CbomApplicationReadinessService.decide(evidence(ke, false, 12, List.of(), Set.of(), 1), NIST, 90, NOW).hndlExposed()).isTrue();
        assertThat(CbomApplicationReadinessService.decide(evidence(ke, false, 5, List.of(), Set.of(), 1), NIST, 90, NOW).hndlExposed()).isFalse();
        assertThat(CbomApplicationReadinessService.decide(evidence(ke, true, null, List.of(), Set.of(), 1), NIST, 90, NOW).hndlExposed()).isTrue();
        var signatureOnly = counts(CbomCryptoFunctionClass.SIGNATURE, CbomQuantumClass.QUANTUM_VULNERABLE, 1);
        assertThat(CbomApplicationReadinessService.decide(evidence(signatureOnly, true, 30, List.of(), Set.of(), 1), NIST, 90, NOW)
                .hndlExposed()).isFalse();
    }
}
