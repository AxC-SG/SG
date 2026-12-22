package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.repo.CbomComponentRepository;
import com.prototype.vulnwatch.repo.CbomRiskFindingRepository;
import com.prototype.vulnwatch.service.BomApiIngestService;
import com.prototype.vulnwatch.service.BomIngestException;
import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

/** The per-document component cap and the typed errors a CI push returns for rejected CBOMs. */
class CbomIngestionLimitsTest {

    private CbomIngestionService service(CbomComponentParser parser) {
        return new CbomIngestionService(parser, mock(CbomRiskEngine.class), mock(CbomRiskScorer.class),
                mock(CbomPostureService.class), mock(CbomComponentRepository.class), mock(CbomRiskFindingRepository.class),
                mock(CbomFindingMirrorService.class));
    }

    /** A record cannot be mocked, so one real component is parsed from the demo CBOM. */
    private static CbomParsedComponent oneComponent() throws IOException {
        try (var in = CbomIngestionLimitsTest.class.getResourceAsStream("/demo-data/checkout-crypto.cbom.json")) {
            return new CbomComponentParser(new com.fasterxml.jackson.databind.ObjectMapper())
                    .parse(in.readAllBytes()).get(0);
        }
    }

    @Test
    void aDocumentAboveTheCapIsRefusedWithItsCountAndTheLimit() throws IOException {
        CbomComponentParser parser = mock(CbomComponentParser.class);
        CbomParsedComponent one = oneComponent();
        when(parser.parse(any())).thenReturn(List.of(one, one, one));
        CbomIngestionService service = service(parser);
        service.setMaxComponents(2);

        assertThatThrownBy(() -> service.prepare("{}".getBytes()))
                .isInstanceOfSatisfying(CbomTooManyComponentsException.class, error -> {
                    assertThat(error.declared()).isEqualTo(3);
                    assertThat(error.limit()).isEqualTo(2);
                    assertThat(error.getMessage()).contains("at most 2");
                });

        service.setMaxComponents(3);
        assertThat(service.prepare("{}".getBytes()).components()).hasSize(3);
        assertThatThrownBy(() -> service.setMaxComponents(0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aCiPushReportsSchemaIssuesAndTheCapWithStableCodesEvenWhenWrapped() {
        var invalid = new CbomValidationException(List.of(new CbomSchemaValidator.Issue("/components/0/name", "is required")));
        BomIngestException schema = BomApiIngestService.classify(new IOException("wrapped", invalid));
        assertThat(schema.status()).isEqualTo(HttpStatus.UNPROCESSABLE_ENTITY);
        assertThat(schema.code()).isEqualTo("CBOM_SCHEMA_INVALID");
        assertThat(schema.issues()).containsExactly(java.util.Map.of("path", "/components/0/name", "message", "is required"));

        BomIngestException cap = BomApiIngestService.classify(new CbomTooManyComponentsException(5, 4));
        assertThat(cap.status()).isEqualTo(HttpStatus.PAYLOAD_TOO_LARGE);
        assertThat(cap.code()).isEqualTo("CBOM_TOO_MANY_COMPONENTS");
        assertThat(cap.issues()).isEmpty();

        assertThat(BomApiIngestService.classify(new IOException("boom")).code()).isEqualTo("INGESTION_FAILED");
    }
}
