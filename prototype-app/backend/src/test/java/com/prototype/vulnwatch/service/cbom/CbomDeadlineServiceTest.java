package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomRiskFinding;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class CbomDeadlineServiceTest {

    private static PqcPolicyProfileService.Profile profile(String id, String keDeprecate, String sigDeprecate) {
        return new PqcPolicyProfileService.Profile(id, id, 1, null, null, Map.of(
                CbomCryptoFunctionClass.KEY_ESTABLISHMENT, new PqcPolicyProfileService.Deadline(LocalDate.parse(keDeprecate), LocalDate.parse("2035-12-31")),
                CbomCryptoFunctionClass.SIGNATURE, new PqcPolicyProfileService.Deadline(LocalDate.parse(sigDeprecate), null)), 2048, 10, false);
    }

    private static final PqcPolicyProfileService.Profile NIST = profile("NIST-IR-8547", "2030-12-31", "2030-12-31");
    private static final PqcPolicyProfileService.Profile CNSA = profile("CNSA-2.0", "2025-12-31", "2025-12-31");

    @Test
    void quantumVulnerableFindingsAreDueOnTheFunctionsDeprecationDate() {
        var keyExchange = CbomDeadlineService.stamp("CBOM-QUANTUM-VULNERABLE", CbomCryptoFunctionClass.KEY_ESTABLISHMENT, NIST);
        assertThat(keyExchange.dueDate()).isEqualTo(LocalDate.parse("2030-12-31"));
        assertThat(keyExchange.profileId()).isEqualTo("NIST-IR-8547");
        assertThat(keyExchange.replacement()).contains("X25519MLKEM768").contains("ML-KEM-768");
        assertThat(CbomDeadlineService.stamp("CBOM-QUANTUM-VULNERABLE", CbomCryptoFunctionClass.SIGNATURE, NIST).replacement())
                .contains("ML-DSA-65").contains("SLH-DSA");
        // Encryption and other functions follow the key-establishment deadline.
        assertThat(CbomDeadlineService.stamp("CBOM-QUANTUM-VULNERABLE", CbomCryptoFunctionClass.ENCRYPTION, CNSA).dueDate())
                .isEqualTo(LocalDate.parse("2025-12-31"));
        assertThat(CbomDeadlineService.stamp("CBOM-QUANTUM-VULNERABLE", null, CNSA).replacement()).isEqualTo("ML-KEM-1024.");
        assertThat(CbomDeadlineService.stamp("CBOM-QUANTUM-VULNERABLE", CbomCryptoFunctionClass.SIGNATURE, CNSA).replacement())
                .contains("ML-DSA-87");
        assertThat(CbomDeadlineService.stamp("CBOM-PQC-TRANSITION", CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CNSA).replacement())
                .contains("ML-KEM-1024");
    }

    @Test
    void weakFindingsGetAReplacementButTheSlaInsteadOfAProfileDate() {
        var hash = CbomDeadlineService.stamp("CBOM-WEAK-ALGORITHM", CbomCryptoFunctionClass.HASH_MAC, NIST);
        assertThat(hash.dueDate()).isNull();
        assertThat(hash.replacement()).contains("SHA-256");
        assertThat(CbomDeadlineService.stamp("CBOM-WEAK-ALGORITHM", CbomCryptoFunctionClass.HASH_MAC, CNSA).replacement()).contains("SHA-384");
        assertThat(CbomDeadlineService.stamp("CBOM-WEAK-ALGORITHM", CbomCryptoFunctionClass.ENCRYPTION, NIST).replacement()).contains("AES-256-GCM");
        assertThat(CbomDeadlineService.stamp("CBOM-WEAK-ALGORITHM", CbomCryptoFunctionClass.SIGNATURE, NIST).replacement()).contains("ML-DSA-65");
        assertThat(CbomDeadlineService.stamp("CBOM-WEAK-KEY", CbomCryptoFunctionClass.SIGNATURE, NIST).replacement())
                .startsWith("A key of at least 2048 bits now");
        assertThat(CbomDeadlineService.stamp("CBOM-WEAK-KEY", CbomCryptoFunctionClass.ENCRYPTION, CNSA).replacement()).isEqualTo("AES-256");
        assertThat(CbomDeadlineService.stamp("CBOM-CERT-WEAK-SIGNATURE", null, NIST).replacement()).contains("SHA-256");
        assertThat(CbomDeadlineService.stamp("CBOM-CERT-EXPIRED", null, NIST)).isNull();
    }

    @Test
    void stampingSetsTheFindingFieldsAndSkipsUnrelatedRules() {
        CbomRiskFinding vulnerable = new CbomRiskFinding();
        vulnerable.setRuleId("CBOM-QUANTUM-VULNERABLE");
        CbomRiskFinding expired = new CbomRiskFinding();
        expired.setRuleId("CBOM-CERT-EXPIRED");
        CbomDeadlineService.stamp(List.of(vulnerable, expired), CbomCryptoFunctionClass.KEY_ESTABLISHMENT, NIST);
        assertThat(vulnerable.getDueDate()).isEqualTo(LocalDate.parse("2030-12-31"));
        assertThat(vulnerable.getProfileId()).isEqualTo("NIST-IR-8547");
        assertThat(vulnerable.getRecommendedReplacement()).isNotBlank();
        assertThat(expired.getProfileId()).isNull();
        CbomDeadlineService.stamp(List.of(expired), CbomCryptoFunctionClass.KEY_ESTABLISHMENT, null);
        assertThat(expired.getDueDate()).isNull();
    }

    @Test
    void anAlgorithmTheProfileDoesNotAcceptIsDueWithTheClassicalOnes() {
        var nist = CbomDeadlineService.stamp("CBOM-PROFILE-NOT-ACCEPTED", CbomCryptoFunctionClass.KEY_ESTABLISHMENT, NIST);
        assertThat(nist.dueDate()).isEqualTo(java.time.LocalDate.of(2030, 12, 31));
        assertThat(nist.replacement()).isEqualTo("ML-KEM-768, alone or in X25519MLKEM768.");
        assertThat(CbomDeadlineService.stamp("CBOM-PROFILE-NOT-ACCEPTED", CbomCryptoFunctionClass.KEY_ESTABLISHMENT, CNSA).replacement()).isEqualTo("ML-KEM-1024.");
        assertThat(CbomDeadlineService.stamp("CBOM-PROFILE-NOT-ACCEPTED", CbomCryptoFunctionClass.ENCRYPTION, CNSA).replacement()).isEqualTo("AES-256-GCM.");
        assertThat(CbomDeadlineService.stamp("CBOM-PROFILE-NOT-ACCEPTED", CbomCryptoFunctionClass.HASH_MAC, NIST).replacement()).contains("SHA-256");
    }
}
