package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class CbomInventoryReportsServiceTest {
    @Test
    void scopesBothReadsToTenantAndApplicationWithoutWritingOrSelectingKeyValues() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        UUID tenant = UUID.randomUUID(), application = UUID.randomUUID();
        when(jdbc.queryForList(anyString(), any(Object[].class))).thenReturn(List.of(Map.of("id", "example")));
        var report = new CbomInventoryReportsService(jdbc).read(tenant, application);
        assertThat(report.components()).hasSize(1);
        assertThat(report.applications()).hasSize(1);
        verify(jdbc, times(2)).queryForList(argThat(sql -> sql.contains("a.tenant_id=?") || sql.contains("c.tenant_id=?")), eq(tenant), eq(application));
        verifyNoMoreInteractions(jdbc);
    }

    @Test
    void groupsAlgorithmsByFamilyAndNamesTheStrengthAKeyInherits() {
        var rows = CbomInventoryReportsService.describe(List.of(
                algorithm("a1", "ML-DSA-65"), algorithm("a2", "ML-DSA"), algorithm("a3", "RSA-2048"),
                Map.of("id", "a4", "asset_type", "ALGORITHM", "name", "1.2.840.113549.1.1.1"),
                algorithm("a5", "Ed25519"), algorithm("a6", "DSA"), algorithm("a7", "UOV"),
                key("k1", "a1"), key("k2", "a2"), key("k3", "a5"), key("k4", "a6"), key("k5", "a3"), key("k6", "missing")));
        assertThat(rows).extracting(r -> r.get("algorithm_family")).containsExactly("ML-DSA", "ML-DSA", "RSA", "RSA",
                "EdDSA", "DSA", "UOV", "ML-DSA", "ML-DSA", "EdDSA",
                "DSA", "RSA", null);
        assertThat(CbomInventoryReportsService.describe(List.of(algorithm("ec", "EC-secp256r1"))).get(0))
                .containsEntry("key_strength", "256-bit curve");
        assertThat(rows.subList(7, 13)).extracting(r -> r.get("key_strength"))
                .containsExactly("ML-DSA-65", null, "255-bit curve", null, "2048 bits", null);
        assertThat(rows).allSatisfy(r -> assertThat(r).doesNotContainKeys("oid", "algorithm_ids", "declared_family"));
    }

    private static Map<String, Object> algorithm(String id, String name) {
        return Map.of("id", id, "asset_type", "ALGORITHM", "name", name);
    }

    private static Map<String, Object> key(String id, String algorithmId) {
        return Map.of("id", id, "asset_type", "RELATED_CRYPTO_MATERIAL", "name", id, "algorithm_ids", algorithmId);
    }
}
