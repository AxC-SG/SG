package com.prototype.vulnwatch.service.vulningestion;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvEvent;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvPackage;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvRange;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilityTarget;
import com.prototype.vulnwatch.domain.VulnerabilityTargetType;
import com.prototype.vulnwatch.service.ObservationIngestionService;
import com.prototype.vulnwatch.service.VulnerabilityIntelligenceService.ObservationUpsertRequest;
import com.prototype.vulnwatch.service.VulnerabilityIntelligenceService.ObservationUpsertResult;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class OsvCorrelationProjectorTest {

    @Mock ObservationIngestionService observations;
    @Mock VulnerabilityIngestionCommonSupport support;

    private static OsvVulnerability record(String id, String ecosystem, String name, List<OsvEvent> events, List<String> versions) {
        OsvAffected affected = new OsvAffected();
        affected.setPackage_info(OsvPackage.builder().ecosystem(ecosystem).name(name).build());
        if (events != null) affected.setRanges(List.of(new OsvRange("ECOSYSTEM", events)));
        affected.setVersions(versions);
        return OsvVulnerability.builder().id(id).summary("summary").modified(Instant.parse("2026-12-01T00:00:00Z"))
                .affected(List.of(affected)).build();
    }

    private static OsvEvent introduced(String version) { return new OsvEvent(version, null, null); }
    private static OsvEvent fixed(String version) { return new OsvEvent(null, version, null); }

    @Test
    void maliciousRecordsKeepTheirIdAndAreCritical() {
        OsvVulnerability record = record("MAL-2026-1234", "PyPI", "litellm", null, List.of("1.82.7", "1.82.8"));
        record.setAliases(List.of("CVE-2026-1111"));
        assertThat(OsvCorrelationProjector.externalId(record)).isEqualTo("MAL-2026-1234");
        assertThat(OsvCorrelationProjector.severity(record, "UNKNOWN")).isEqualTo("CRITICAL");
        assertThat(OsvCorrelationProjector.ranges(record)).extracting(OsvCorrelationProjector.Range::exact)
                .containsExactly("1.82.7", "1.82.8");
    }

    @Test
    void singleCveAliasBecomesTheCanonicalId() {
        OsvVulnerability record = record("PYSEC-2024-1", "PyPI", "langchain", List.of(introduced("0"), fixed("0.1.5")), null);
        record.setAliases(List.of("CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"));
        assertThat(OsvCorrelationProjector.externalId(record)).isEqualTo("CVE-2024-0001");
        assertThat(OsvCorrelationProjector.ranges(record)).containsExactly(
                new OsvCorrelationProjector.Range("pypi", "langchain", null, "0.1.5", null, null));
    }

    @Test
    void openRangesAndMultipleSegmentsAreKept() {
        OsvVulnerability open = record("MAL-2026-1", "npm", "evil", List.of(introduced("0")), null);
        assertThat(OsvCorrelationProjector.ranges(open)).containsExactly(
                new OsvCorrelationProjector.Range("npm", "evil", null, null, null, null));

        OsvVulnerability split = record("GO-2025-1", "Go", "github.com/ollama/ollama",
                List.of(introduced("0"), fixed("0.1.5"), introduced("0.2.0"), fixed("0.2.3")), null);
        assertThat(OsvCorrelationProjector.ranges(split)).hasSize(2);
    }

    @Test
    void ghsaRecordsAndDistributionsAreNotProjected() {
        assertThat(OsvCorrelationProjector.projects(record("GHSA-aaaa-bbbb-cccc", "npm", "x", List.of(introduced("0")), null))).isFalse();
        assertThat(OsvCorrelationProjector.projects(record("DSA-1-1", "Debian:12", "openssl", List.of(introduced("0")), null))).isFalse();
    }

    @Test
    void projectStagesAnObservationAndAdvisoryPackageTargets() {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId("MAL-2026-1234");
        when(observations.upsertObservation(any())).thenReturn(new ObservationUpsertResult(vulnerability, false, true));
        when(support.firstNonBlank(any(String[].class))).thenAnswer(call -> {
            for (Object value : call.getRawArguments()) if (value instanceof String text && !text.isBlank()) return text;
            return null;
        });
        when(support.createTarget(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(new VulnerabilityTarget());
        OsvVulnerability record = record("MAL-2026-1234", "PyPI", "litellm", null, List.of("1.82.7", "1.82.8"));

        new OsvCorrelationProjector(observations, support).project(record, "{}", "UNKNOWN", null, null);

        ArgumentCaptor<ObservationUpsertRequest> request = ArgumentCaptor.forClass(ObservationUpsertRequest.class);
        verify(observations).upsertObservation(request.capture());
        assertThat(request.getValue().externalId()).isEqualTo("MAL-2026-1234");
        assertThat(request.getValue().sourceSystem()).isEqualTo("osv");
        assertThat(request.getValue().severity()).isEqualTo("CRITICAL");
        verify(support).replaceTargetsForRecord(vulnerability, List.of("osv"), "MAL-2026-1234");
        verify(support, times(2)).createTarget(eq(vulnerability), any(), eq(VulnerabilityTargetType.ADVISORY_PACKAGE),
                eq("pypi::litellm"), eq("pypi"), any(), eq("litellm"), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), eq("osv"), any());
        verify(support, times(2)).saveTarget(any(VulnerabilityTarget.class));
        verify(support, never()).withdrawSource(any(), any(), any());
    }

    @Test
    void withdrawnRecordsWithdrawTheSource() {
        Vulnerability vulnerability = new Vulnerability();
        when(observations.upsertObservation(any())).thenReturn(new ObservationUpsertResult(vulnerability, false, true));
        OsvVulnerability record = record("MAL-2026-9", "npm", "evil", List.of(introduced("0")), null);
        record.setWithdrawn(Instant.parse("2026-12-02T00:00:00Z"));

        new OsvCorrelationProjector(observations, support).project(record, "{}", null, null, null);

        verify(support).withdrawSource(vulnerability, "osv", "MAL-2026-9");
        verify(support, never()).replaceTargetsForRecord(any(), any(), any());
    }

    @Test
    void unusableRecordsStageNothing() {
        new OsvCorrelationProjector(observations, support)
                .project(record("GHSA-aaaa-bbbb-cccc", "npm", "x", List.of(introduced("0")), null), "{}", null, null, null);
        verifyNoInteractions(observations, support);
    }
}
