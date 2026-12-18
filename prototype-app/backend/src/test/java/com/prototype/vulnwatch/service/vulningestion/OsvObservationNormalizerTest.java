package com.prototype.vulnwatch.service.vulningestion;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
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

/** OSV records are keyed like component package URLs, and only records correlation can use are staged. */
@ExtendWith(MockitoExtension.class)
class OsvObservationNormalizerTest {

    @Mock ObservationIngestionService observations;
    @Mock VulnerabilityIngestionCommonSupport support;

    private OsvObservationNormalizer normalizer() {
        return new OsvObservationNormalizer(observations, support, new ObjectMapper().registerModule(new JavaTimeModule()));
    }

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

    private Vulnerability stagesObservation() {
        Vulnerability vulnerability = new Vulnerability();
        when(observations.upsertObservation(any())).thenReturn(new ObservationUpsertResult(vulnerability, false, true));
        return vulnerability;
    }

    private void createsTargets() {
        when(support.createTarget(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(new VulnerabilityTarget());
    }

    @Test
    void maliciousRecordsKeepTheirIdEvenWithOneCveAliasAndAreCritical() throws Exception {
        stagesObservation();
        createsTargets();
        OsvVulnerability record = record("MAL-2026-1234", "PyPI", "litellm", null, List.of("1.82.7", "1.82.8"));
        record.setAliases(List.of("CVE-2026-1111"));

        normalizer().stage(record);

        ArgumentCaptor<ObservationUpsertRequest> request = ArgumentCaptor.forClass(ObservationUpsertRequest.class);
        verify(observations).upsertObservation(request.capture());
        assertThat(request.getValue().externalId()).isEqualTo("MAL-2026-1234");
        assertThat(request.getValue().severity()).isEqualTo("CRITICAL");
        verify(support, times(2)).saveTargetWithDedupe(any(), any());
    }

    @Test
    void singleCveAliasBecomesTheCanonicalId() {
        OsvVulnerability record = record("PYSEC-2024-1", "PyPI", "langchain", List.of(introduced("0"), fixed("0.1.5")), null);
        record.setAliases(List.of("CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"));
        assertThat(OsvObservationNormalizer.externalId(record)).isEqualTo("CVE-2024-0001");
        record.setAliases(List.of("CVE-2024-0001", "CVE-2024-0002"));
        assertThat(OsvObservationNormalizer.externalId(record)).isEqualTo("PYSEC-2024-1");
    }

    @Test
    void goTargetsAreKeyedAsGolangLikeComponentPackageUrls() throws Exception {
        Vulnerability vulnerability = stagesObservation();
        createsTargets();

        normalizer().stage(record("GO-2025-1", "Go", "github.com/ollama/ollama", List.of(introduced("0"), fixed("0.1.5")), null));

        verify(support).createTarget(eq(vulnerability), any(), eq(VulnerabilityTargetType.ADVISORY_PACKAGE),
                eq("golang::github.com/ollama/ollama"), eq("golang"), any(), eq("github.com/ollama/ollama"), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), eq("osv"), any());
    }

    @Test
    void pypiNamesFollowPep503() throws Exception {
        Vulnerability vulnerability = stagesObservation();
        createsTargets();

        normalizer().stage(record("PYSEC-2025-2", "PyPI", "Foo_Bar.baz", List.of(introduced("0"), fixed("1.0")), null));

        verify(support).createTarget(eq(vulnerability), any(), eq(VulnerabilityTargetType.ADVISORY_PACKAGE),
                eq("pypi::foo-bar-baz"), eq("pypi"), any(), eq("foo-bar-baz"), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), eq("osv"), any());
    }

    @Test
    void ghsaRecordsFromOsvAreNotStaged() throws Exception {
        normalizer().stage(record("GHSA-aaaa-bbbb-cccc", "npm", "x", List.of(introduced("0")), null));
        verifyNoInteractions(observations, support);
    }

    @Test
    void distributionRecordsAreObservationsWithoutPackageTargets() throws Exception {
        Vulnerability vulnerability = stagesObservation();

        normalizer().stage(record("DSA-1-1", "Debian:12", "openssl", List.of(introduced("0"), fixed("3.0.1")), null));

        verify(support).replaceTargetsForRecord(vulnerability, List.of("osv"), "DSA-1-1");
        verify(support, never()).saveTargetWithDedupe(any(), any());
    }

    @Test
    void packageEcosystemsWithoutAComparatorKeepTheirRanges() throws Exception {
        stagesObservation();
        createsTargets();

        normalizer().stage(record("OSV-2026-3", "GitHub Actions", "anthropics/claude-code-action",
                List.of(introduced("0"), fixed("1.0.5")), null));

        verify(support).createTarget(any(), any(), eq(VulnerabilityTargetType.ADVISORY_PACKAGE),
                eq("github::anthropics/claude-code-action"), eq("github"), any(), eq("anthropics/claude-code-action"), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), eq("osv"), any());
    }

    @Test
    void theGhsaArchiveStagesItsOwnRecords() throws Exception {
        stagesObservation();
        createsTargets();

        normalizer().stage(record("GHSA-aaaa-bbbb-cccc", "npm", "x", List.of(introduced("0"), fixed("1.0.0")), null), "ghsa");

        ArgumentCaptor<ObservationUpsertRequest> request = ArgumentCaptor.forClass(ObservationUpsertRequest.class);
        verify(observations).upsertObservation(request.capture());
        assertThat(request.getValue().sourceSystem()).isEqualTo("ghsa");
        verify(support).saveTargetWithDedupe(any(), any());
    }

    @Test
    void aRecordWithoutModifiedStillStages() throws Exception {
        stagesObservation();
        createsTargets();
        OsvVulnerability record = record("MAL-2026-7", "npm", "evil", List.of(introduced("0")), null);
        record.setModified(null);

        normalizer().stage(record);

        verify(support).saveTargetWithDedupe(any(), any());
    }

    @Test
    void withdrawnRecordsWithdrawTheSource() throws Exception {
        Vulnerability vulnerability = stagesObservation();
        OsvVulnerability record = record("MAL-2026-9", "npm", "evil", List.of(introduced("0")), null);
        record.setWithdrawn(Instant.parse("2026-12-02T00:00:00Z"));

        normalizer().stage(record);

        verify(support).withdrawSource(vulnerability, "osv", "MAL-2026-9");
        verify(support, never()).replaceTargetsForRecord(any(), any(), any());
    }
}
