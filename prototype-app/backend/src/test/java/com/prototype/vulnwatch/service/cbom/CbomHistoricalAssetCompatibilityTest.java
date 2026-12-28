package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.CbomComponentRepository;
import com.prototype.vulnwatch.repo.CbomRelationshipRepository;
import com.prototype.vulnwatch.service.AuditEventService;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.jdbc.core.JdbcTemplate;

class CbomHistoricalAssetCompatibilityTest {
    @Test void historicalUnknownRemainsUnassessed() {
        CbomComponent component = historical();
        var result = CbomQuantumClassifier.classifyOwn(component, CbomRiskEngine.baseline().identity());
        assertThat(result.quantumClass()).isEqualTo(CbomQuantumClass.UNKNOWN);
        assertThat(result.reason()).contains("historical asset");
    }

    @Test void newImportsStillRejectUnsupportedCryptoTypes() {
        byte[] json = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
                  {"type":"cryptographic-asset","name":"Unclassified","cryptoProperties":{"assetType":"unknown"}}
                ]}
                """.getBytes(StandardCharsets.UTF_8);
        assertThatThrownBy(() -> new CbomComponentParser(new ObjectMapper()).parse(json))
                .isInstanceOf(CbomValidationException.class);
    }

    @ParameterizedTest @ValueSource(strings = {"1.6", "1.7"})
    void mergedExportsPreserveHistoricalRecordsWithoutInventingCryptoTypes(String spec) {
        UUID tenantId = UUID.randomUUID(), assetId = UUID.randomUUID(), bomId = UUID.randomUUID();
        Tenant tenant = new Tenant(); tenant.setId(tenantId);
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        CbomComponentRepository repository = mock(CbomComponentRepository.class);
        when(jdbc.queryForList(anyString(), eq(tenantId), eq(assetId)))
                .thenReturn(List.of(Map.of("name", "Test application", "identifier", "urn:test:application")));
        when(jdbc.queryForList(anyString(), eq(UUID.class), eq(tenantId), eq(assetId))).thenReturn(List.of(bomId));
        when(repository.findByTenant_IdAndSourceBom_IdAndActiveTrue(tenantId, bomId)).thenReturn(List.of(historical()));
        var service = new CbomExportService(jdbc, repository, mock(CbomRelationshipRepository.class), new ObjectMapper(), mock(AuditEventService.class));
        var document = service.export(tenant, assetId, spec).orElseThrow();
        assertThat(document.path("components").size()).isEqualTo(1);
        var component = document.path("components").get(0);
        assertThat(component.path("type").asText()).isEqualTo("data");
        assertThat(component.has("cryptoProperties")).isFalse();
        assertThat(component.path("properties").toString()).contains("scoutgrid:historical-asset-type", "UNKNOWN");
        assertThat(CbomSchemaValidator.validate(document).valid()).isTrue();
    }

    private static CbomComponent historical() {
        CbomComponent component = new CbomComponent();
        component.setAssetType(CbomAssetType.UNKNOWN);
        component.setName("Historical unclassified asset");
        component.setBomRef("historical-unclassified");
        return component;
    }
}
