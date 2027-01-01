package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.Blocker;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.Readiness;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService.State;
import com.prototype.vulnwatch.service.cbom.CbomFrameworkCoverageService.Alignment;
import com.prototype.vulnwatch.service.cbom.CbomFrameworkCoverageService.Use;
import com.prototype.vulnwatch.service.cbom.CbomFrameworkResults.Result;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class CbomFrameworkCoverageTest {

    private static final String NIST = "NIST-IR-8547", CNSA = "CNSA-2.0";
    private static final CbomFrameworkResults RESULTS = new CbomPolicyCatalog("classpath:cbom-policy/index.json").frameworks();
    private static final CbomAlgorithmIdentity TABLE = CbomRiskEngine.baseline().identity();

    @Test
    void everyShippedRuleAndSymmetricFamilyAnswersForBothFrameworks() {
        var live = CbomRiskEngine.baseline();
        assertThat(RESULTS.frameworks()).extracting(CbomFrameworkResults.Framework::id).containsExactly(NIST, CNSA);
        assertThat(RESULTS.rules().keySet()).containsExactlyInAnyOrderElementsOf(live.rulePackage().rules().stream().map(CbomRulePackageRegistry.Rule::id).toList());
        // The framework ID selects the profile that says which post-quantum algorithms are accepted.
        assertThat(live.rulePackage().eligibility().profiles().keySet()).contains(NIST, CNSA);
        assertThat(live.identity().entries().stream().filter(e -> e.quantumClass().name().equals("QUANTUM_SAFE_SYMMETRIC"))
                .map(CbomAlgorithmIdentity.Entry::family).distinct().toList())
                .allMatch(family -> RESULTS.symmetric().stream().anyMatch(row -> row.family().equals(family) && row.when() == null)
                        || RESULTS.symmetric().stream().anyMatch(row -> row.family().equals(family)));
        assertThat(RESULTS.forRule("CBOM-QUANTUM-VULNERABLE")).extracting(CbomFrameworkResults.RuleFramework::result)
                .containsExactly(Result.NOT_ACCEPTED, Result.NOT_ACCEPTED);
        // The rule follows the selected profile, and everything NIST refuses NSA refuses too, but not the reverse.
        assertThat(RESULTS.forRule("CBOM-PROFILE-NOT-ACCEPTED")).extracting(CbomFrameworkResults.RuleFramework::result)
                .containsExactly(Result.CONDITIONAL, Result.NOT_ACCEPTED);
        assertThat(RESULTS.symmetric()).filteredOn(row -> row.answers().get(NIST).result() == Result.NOT_ACCEPTED)
                .allMatch(row -> row.answers().get(CNSA).result() == Result.NOT_ACCEPTED);
        var accepted = live.rulePackage().eligibility().profiles();
        for (var rule : accepted.get(CNSA).accepted()) {
            assertThat(accepted.get(NIST).accepted()).anyMatch(nist -> nist.family().equals(rule.family())
                    && nist.parameterSets().containsAll(rule.parameterSets()));
        }
        assertThat(RESULTS.forRule("CBOM-CERT-EXPIRED")).extracting(CbomFrameworkResults.RuleFramework::result)
                .containsExactly(Result.NOT_COVERED, Result.NOT_COVERED);
    }

    @ParameterizedTest
    @CsvSource(nullValues = "-", value = {
        "AES-256-GCM,-,-,ACCEPTED,ACCEPTED", "AES-128-GCM-128-12,-,-,ACCEPTED,NOT_ACCEPTED", "AES-GCM,-,-,ACCEPTED,UNKNOWN",
        "AES,256,-,ACCEPTED,ACCEPTED", "AES,-,256,ACCEPTED,ACCEPTED", "AES-CBC,-,192,ACCEPTED,NOT_ACCEPTED",
        "SHA-256,256,-,ACCEPTED,NOT_ACCEPTED", "SHA-384,-,-,ACCEPTED,ACCEPTED", "SHA-512,512,-,ACCEPTED,ACCEPTED",
        "SHA-224,-,-,NOT_ACCEPTED,NOT_ACCEPTED", "SHA-512/224,224,-,NOT_ACCEPTED,NOT_ACCEPTED", "SHA-512/256,-,-,ACCEPTED,NOT_ACCEPTED",
        "SHA-2,-,-,UNKNOWN,UNKNOWN", "SHA-2,384,-,ACCEPTED,ACCEPTED", "SHA3,-,-,UNKNOWN,NOT_ACCEPTED", "SHA3-384,384,-,ACCEPTED,CONDITIONAL",
        "SHA3-256,-,-,ACCEPTED,NOT_ACCEPTED", "SHAKE256,256,-,ACCEPTED,NOT_ACCEPTED", "HMAC-SHA-1,-,-,NOT_ACCEPTED,NOT_ACCEPTED",
        "HMAC,SHA-256,-,ACCEPTED,NOT_ACCEPTED", "HMAC-SHA-384,-,-,ACCEPTED,ACCEPTED", "HMAC-SHA3-384,-,-,ACCEPTED,CONDITIONAL", "HMAC-SHA3-256,-,-,ACCEPTED,NOT_ACCEPTED", "HMAC,-,-,UNKNOWN,UNKNOWN",
        "HKDF-SHA-256,-,-,ACCEPTED,NOT_ACCEPTED", "bcrypt,-,-,NOT_COVERED,NOT_ACCEPTED", "ChaCha20-Poly1305,-,-,NOT_ACCEPTED,NOT_ACCEPTED",
        "Fernet,-,-,ACCEPTED,NOT_ACCEPTED", "RIPEMD-160,160,-,NOT_ACCEPTED,NOT_ACCEPTED"})
    void symmetricAlgorithms(String name, String parameterSet, Integer keySize, Result nist, Result cnsa) {
        CbomComponent c = algorithm(name, parameterSet, keySize);
        var identity = TABLE.resolve(c).orElseThrow();
        assertThat(RESULTS.symmetric(NIST, identity.family(), name, parameterSet, identity.keySize()).result()).isEqualTo(nist);
        assertThat(RESULTS.symmetric(CNSA, identity.family(), name, parameterSet, identity.keySize()).result()).isEqualTo(cnsa);
    }

    @Test
    void readyApplicationsAreStillHeldToTheSymmetricRequirements() {
        Use aes128 = new Use("AES-128", algorithm("AES-128", null, null)), aes = new Use("AES", algorithm("AES", null, null));
        assertThat(judge(NIST, State.PQC_READY, List.of(aes128)).result()).isEqualTo(Alignment.ALIGNED);
        var refused = judge(CNSA, State.PQC_READY, List.of(aes128, aes));
        assertThat(refused.result()).isEqualTo(Alignment.NOT_ALIGNED);
        assertThat(refused.reasons()).containsExactly("AES-128: CNSA 2.0 requires 256-bit AES keys.");
        assertThat(judge(CNSA, State.PQC_READY, List.of(aes)).result()).as("a missing key size is not a pass").isEqualTo(Alignment.UNKNOWN);
        assertThat(judge(CNSA, State.PQC_READY, List.of(new Use("session key", null))).result()).isEqualTo(Alignment.UNKNOWN);
    }

    @Test
    void aKnownUnacceptedUseOutweighsGapsAndGapsNeverPass() {
        Blocker gap = new Blocker("INCOMPLETE_LIBRARY_COVERAGE", "Missing: a library."), draft = new Blocker("PRE_STANDARD_PQC", "1 draft asset.");
        assertThat(judge(NIST, State.INSUFFICIENT_EVIDENCE, List.of(), gap).result()).isEqualTo(Alignment.UNKNOWN);
        assertThat(judge(NIST, State.INSUFFICIENT_EVIDENCE, List.of(), gap, draft)).satisfies(result -> {
            assertThat(result.result()).isEqualTo(Alignment.NOT_ALIGNED);
            assertThat(result.reasons()).containsExactly("1 draft asset.");
        });
        assertThat(judge(NIST, State.NO_CRYPTO_EVIDENCE, List.of()).result()).isEqualTo(Alignment.UNKNOWN);
        assertThat(judge(NIST, State.IN_TRANSITION, List.of()).result()).isEqualTo(Alignment.NOT_ALIGNED);
        assertThat(judge(CNSA, State.QUANTUM_VULNERABLE, List.of(), new Blocker("VULNERABLE_SIGNATURE", "1 asset.")).reasons())
                .containsExactly("1 asset: CNSA 2.0 has no classical public-key algorithms.");
    }

    @Test
    void protocolsAreJudgedOnEveryCipherTheyAllow() {
        CbomComponent tls = new CbomComponent();
        tls.setAssetType(CbomAssetType.PROTOCOL);
        tls.setName("TLS");
        tls.setCipherSuites("[{\"name\":\"TLS_AES_256_GCM_SHA384\"}]");
        assertThat(judge(CNSA, State.PQC_READY, List.of(new Use("TLS", tls))).result()).isEqualTo(Alignment.ALIGNED);
        tls.setCipherSuites("[{\"name\":\"TLS_AES_256_GCM_SHA384\"},{\"name\":\"TLS_AES_128_GCM_SHA256\"}]");
        assertThat(judge(CNSA, State.PQC_READY, List.of(new Use("TLS", tls))).reasons()).hasSize(2).first().asString().startsWith("TLS allows AES-128");
        assertThat(judge(NIST, State.PQC_READY, List.of(new Use("TLS", tls))).result()).isEqualTo(Alignment.ALIGNED);
        CbomComponent ike = new CbomComponent();
        ike.setAssetType(CbomAssetType.PROTOCOL);
        ike.setName("IKE");
        ike.setIkev2TransformTypes("{\"encr\":[{\"name\":\"ENCR_AES_GCM_16\",\"keyLength\":256}],\"prf\":[{\"name\":\"PRF_HMAC_SHA2_384\"}],\"integ\":[{\"name\":\"AUTH_HMAC_SHA2_256_128\"}]}");
        assertThat(judge(CNSA, State.PQC_READY, List.of(new Use("IKE", ike))).reasons()).singleElement().asString().contains("SHA256");
    }

    @Test
    void percentagesSeparateAlignmentFromEvidence() {
        var framework = RESULTS.frameworks().get(0);
        var summary = CbomFrameworkCoverageService.summarise(framework, List.of(result(Alignment.ALIGNED), result(Alignment.NOT_ALIGNED),
                result(Alignment.NOT_ALIGNED), result(Alignment.UNKNOWN)));
        assertThat(summary.alignedPercent()).isEqualTo(33);
        assertThat(summary.evidencePercent()).isEqualTo(75);
        assertThat(CbomFrameworkCoverageService.summarise(framework, List.of(result(Alignment.UNKNOWN))).alignedPercent()).isNull();
    }

    private static CbomFrameworkCoverageService.ApplicationResult result(Alignment alignment) {
        return new CbomFrameworkCoverageService.ApplicationResult(UUID.randomUUID(), "app", alignment, List.of());
    }

    private static CbomFrameworkCoverageService.ApplicationResult judge(String framework, State state, List<Use> uses, Blocker... blockers) {
        Readiness readiness = new Readiness(state, null, Map.of(), 0, 0, 0, false, 0, 0, null, 0, null, List.of(blockers), null, "NONE", List.of());
        return CbomFrameworkCoverageService.judge(UUID.randomUUID(), "app", framework, readiness, uses, RESULTS, TABLE);
    }

    private static CbomComponent algorithm(String name, String parameterSet, Integer keySize) {
        CbomComponent c = new CbomComponent();
        c.setAssetType(CbomAssetType.ALGORITHM);
        c.setName(name);
        c.setParameterSetIdentifier(parameterSet);
        c.setKeySize(keySize);
        return c;
    }
}
