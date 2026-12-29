package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.AlgorithmReview;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.Blocker;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.Evidence;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.Readiness;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.State;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

/** From one declared algorithm to the application state, through the packaged identity table and profile eligibility. */
class CbomPqcEligibilityTest {

    private static final Instant NOW = Instant.parse("2026-12-28T00:00:00Z");
    private static final CbomRulePackageRegistry REGISTRY = new CbomRulePackageRegistry(new ObjectMapper(), "classpath:cbom-rules/index.json", "");
    private static final CbomRulePackageRegistry.RulePackage RULES = REGISTRY.find("scoutgrid-baseline", "2.2.0").orElseThrow();
    private static final String NIST = "NIST-IR-8547", CNSA = "CNSA-2.0";

    @ParameterizedTest(name = "{0}: NIST {1}, CNSA {2}")
    @CsvSource({
            "ML-KEM-512, PQC_READY, IN_TRANSITION",
            "ML-KEM-768, PQC_READY, IN_TRANSITION",
            "ML-KEM-1024, PQC_READY, PQC_READY",
            "ML-DSA-44, PQC_READY, IN_TRANSITION",
            "ML-DSA-65, PQC_READY, IN_TRANSITION",
            "ML-DSA-87, PQC_READY, PQC_READY",
            "HashML-DSA-87, PQC_READY, IN_TRANSITION",
            "HashML-DSA-87-with-SHA512, PQC_READY, IN_TRANSITION",
            "SLH-DSA-SHA2-128s, PQC_READY, IN_TRANSITION",
            "HashSLH-DSA-SHAKE-256f, PQC_READY, IN_TRANSITION",
            // CNSA 2.0 accepts these only for signing software and firmware, which a CBOM does not show.
            "LMS_SHA256_M32_H10, PQC_READY, INSUFFICIENT_EVIDENCE",
            "XMSS-SHA2_10_256, PQC_READY, INSUFFICIENT_EVIDENCE",
            "XMSSMT-SHA2_20/2_256, PQC_READY, IN_TRANSITION",
            "X25519MLKEM768, PQC_READY, IN_TRANSITION",
            "SecP256r1MLKEM768, PQC_READY, IN_TRANSITION",
            "SecP384r1MLKEM1024, PQC_READY, IN_TRANSITION",
            // Recognised hybrids that are not on the NIST list.
            "X25519MLKEM768Draft00, IN_TRANSITION, IN_TRANSITION",
            "X-Wing, IN_TRANSITION, IN_TRANSITION",
            "mlkem768x25519-sha256, IN_TRANSITION, IN_TRANSITION",
            "MLDSA44-Ed25519, IN_TRANSITION, IN_TRANSITION",
            "sntrup761x25519-sha512, IN_TRANSITION, IN_TRANSITION",
            "sntrup761x25519-sha512@openssh.com, IN_TRANSITION, IN_TRANSITION",
            "Falcon-512, IN_TRANSITION, IN_TRANSITION",
            "HQC-128, IN_TRANSITION, IN_TRANSITION",
            "FrodoKEM-976, IN_TRANSITION, IN_TRANSITION",
            // The parameter set decides, so without one there is a gap.
            "ML-KEM, INSUFFICIENT_EVIDENCE, INSUFFICIENT_EVIDENCE",
            "ML-DSA, INSUFFICIENT_EVIDENCE, INSUFFICIENT_EVIDENCE",
            "SLH-DSA-SHA2-128, INSUFFICIENT_EVIDENCE, IN_TRANSITION",
    })
    void aProfileAcceptsOnlyWhatItLists(String name, State nist, State cnsa) {
        assertThat(readiness(NIST, algorithm(name)).state()).as("NIST").isEqualTo(nist);
        assertThat(readiness(CNSA, algorithm(name)).state()).as("CNSA").isEqualTo(cnsa);
        assertThat(readiness("CUSTOM", algorithm(name)).state()).as("Custom follows NIST").isEqualTo(nist);
    }

    @Test
    void hssIsNotLmsUnderCnsaAndAnUnclearHssLmsIsAGap() {
        CbomComponent hss = algorithm("HSS");
        hss.setParameterSetIdentifier("LMS_SHA256_M32_H10");
        assertThat(readiness(CNSA, hss).state()).isEqualTo(State.IN_TRANSITION);
        assertThat(readiness(NIST, hss).state()).isEqualTo(State.PQC_READY);
        CbomComponent either = algorithm("HSS-LMS");
        either.setOid("1.2.840.113549.1.9.16.3.17");
        either.setParameterSetIdentifier("LMS_SHA256_M32_H10");
        assertThat(readiness(CNSA, either).state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
    }

    @Test
    void theBlockerNamesTheAlgorithmTheProfileAndTheReason() {
        assertThat(readiness(CNSA, algorithm("ML-KEM-512")).blockers()).containsExactly(new Blocker("ALGORITHM_NOT_ACCEPTED",
                "ML-KEM-512: not accepted by the CNSA 2.0 profile: the profile requires ML-KEM-1024."));
        assertThat(readiness(NIST, algorithm("Falcon-512")).blockers()).containsExactly(new Blocker("ALGORITHM_NOT_ACCEPTED",
                "Falcon-512: not accepted by the NIST profile: it has no final NIST standard."));
    }

    @Test
    void theParameterSetMayComeFromTheOidOrTheParameterField() {
        CbomComponent byOid = algorithm("key encapsulation");
        byOid.setOid("2.16.840.1.101.3.4.4.3");
        CbomComponent byField = algorithm("ML-KEM");
        byField.setParameterSetIdentifier("1024");
        assertThat(readiness(CNSA, byOid).state()).isEqualTo(State.PQC_READY);
        assertThat(readiness(CNSA, byField).state()).isEqualTo(State.PQC_READY);
    }

    @Test
    void anExcludedAlgorithmNeverHidesAWorseStateOrAnotherGap() {
        assertThat(readiness(NIST, algorithm("Falcon-512"), algorithm("ECDH")).state()).isEqualTo(State.QUANTUM_VULNERABLE);
        Readiness mixed = readiness(NIST, algorithm("Falcon-512"), algorithm("mystery-cipher"));
        assertThat(mixed.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        assertThat(mixed.blockers()).extracting(Blocker::kind).contains("ALGORITHM_NOT_ACCEPTED", "UNKNOWN_CRYPTO_CLASSIFICATIONS");
    }

    @Test
    void draftSubmissionsKeepTheirOwnBlocker() {
        assertThat(review(NIST, algorithm("Kyber768"), algorithm("Dilithium3"))).isEqualTo(AlgorithmReview.NONE);
    }

    static Stream<CbomComponent> contradictions() {
        CbomComponent oid = algorithm("RSA-2048");
        oid.setOid("2.16.840.1.101.3.4.4.2");
        CbomComponent set = algorithm("ML-KEM-512");
        set.setOid("2.16.840.1.101.3.4.4.3");
        CbomComponent parameter = algorithm("ML-DSA-87");
        parameter.setParameterSetIdentifier("44");
        CbomComponent family = algorithm("ML-KEM-768");
        family.setAlgorithmFamily("ECDH");
        CbomComponent cipher = algorithm("RSA-2048");
        cipher.setAlgorithmFamily("AES");
        return Stream.of(oid, set, parameter, family, cipher);
    }

    @ParameterizedTest
    @MethodSource("contradictions")
    void contradictingFieldsNeverGiveAReadyResult(CbomComponent component) {
        var classified = CbomQuantumClassifier.classifyOwn(component, RULES.identity());
        assertThat(classified.quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
        assertThat(classified.conflicting()).isTrue();
        Readiness readiness = readiness(NIST, component);
        assertThat(readiness.state()).isEqualTo(State.INSUFFICIENT_EVIDENCE);
        assertThat(readiness.blockers()).filteredOn(blocker -> blocker.kind().equals("CONFLICTING_ALGORITHM_EVIDENCE"))
                .singleElement().satisfies(blocker -> assertThat(blocker.detail()).contains(component.getName(), "contradicts"));
    }

    @Test
    void aPinnedOlderPackageKeepsItsBehaviour() {
        var old = REGISTRY.find("scoutgrid-baseline", "2.1.0").orElseThrow();
        assertThat(old.eligibility().defined()).isFalse();
        CbomComponent hpke = algorithm("MLKEM768-X25519");
        hpke.setAlgorithmFamily("HPKE");
        assertThat(CbomQuantumClassifier.classifyOwn(hpke, old.identity()).quantumClass()).isEqualTo(CbomQuantumClass.QUANTUM_VULNERABLE);
        assertThat(CbomApplicationReadinessService.review(List.of(algorithm("Falcon-512")), old.identity(), old.eligibility(), NIST))
                .isEqualTo(AlgorithmReview.NONE);
    }

    static CbomComponent algorithm(String name) {
        CbomComponent component = new CbomComponent();
        component.setAssetType(CbomAssetType.ALGORITHM);
        component.setName(name);
        return component;
    }

    private static AlgorithmReview review(String profile, CbomComponent... components) {
        return CbomApplicationReadinessService.review(List.of(components), RULES.identity(), RULES.eligibility(), profile);
    }

    private static Readiness readiness(String profile, CbomComponent... components) {
        Map<CbomCryptoFunctionClass, Map<CbomQuantumClass, Integer>> counts = new EnumMap<>(CbomCryptoFunctionClass.class);
        List<String> unknown = new ArrayList<>();
        for (CbomComponent component : components) {
            var result = CbomQuantumClassifier.classifyOwn(component, RULES.identity());
            counts.computeIfAbsent(result.function(), key -> new EnumMap<>(CbomQuantumClass.class)).merge(result.quantumClass(), 1, Integer::sum);
            if (result.quantumClass() == CbomQuantumClass.UNKNOWN) unknown.add(component.getName());
        }
        var evidence = new Evidence(List.of(UUID.randomUUID()), NOW, counts, false, null, List.of(), Set.of(), null, List.of(), List.of(),
                0, Map.of(), 0, unknown, review(profile, components));
        var policy = new PqcPolicyProfileService.Profile(profile, profile, 1, null, null, Map.of(), 2048, 10, false);
        return CbomApplicationReadinessService.decide(evidence, policy, 90, NOW);
    }
}
