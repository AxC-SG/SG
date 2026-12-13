package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/** §12.3 duplicate-ratio alert, §9.2 tenant exclusion values and multi-valued source fields. */
class AssetLinkingServiceRulesTest {

    @Test
    void ratioAlertFiresOnAChangeAboveTheThreshold() {
        assertThat(AssetLinkingService.ratioChanged(0.30, 0.37, 0.2)).isTrue();
        assertThat(AssetLinkingService.ratioChanged(0.30, 0.20, 0.2)).isTrue();
        assertThat(AssetLinkingService.ratioChanged(0.30, 0.33, 0.2)).isFalse();
        assertThat(AssetLinkingService.ratioChanged(0.0, 0.25, 0.2)).isTrue();
        assertThat(AssetLinkingService.ratioChanged(0.0, 0.05, 0.2)).isFalse();
    }

    @Test
    void exclusionValuesAreNormalizedLikeObservations() {
        assertThat(AssetLinkingService.normalizeExclusion("MAC", "00-1A-2B-3C-4D-5E")).isEqualTo("001a2b3c4d5e");
        assertThat(AssetLinkingService.normalizeExclusion("MAC", "not-a-mac")).isNull();
        assertThat(AssetLinkingService.normalizeExclusion("SERIAL", " VMware-42 ")).isEqualTo("vmware-42");
        assertThat(AssetLinkingService.normalizeExclusion("IP", "10.0.0.1")).isEqualTo("10.0.0.1");
        assertThat(AssetLinkingService.normalizeExclusion("IP", "web-01")).isNull();
        assertThat(AssetLinkingService.normalizeExclusion("HOSTNAME", "CORP\\Build-Agent")).isEqualTo("build-agent");
        assertThat(AssetLinkingService.normalizeExclusion("HOSTNAME", "build.corp.example.com")).isEqualTo("build.corp.example.com");
        assertThat(AssetLinkingService.normalizeExclusion("SERIAL", "  ")).isNull();
    }

    @Test
    void multiValuedFieldsSplitOnCommasSemicolonsAndSpaces() {
        assertThat(AssetIdentityObservationService.splitValues("00:1A:2B:3C:4D:5E, 00:1A:2B:3C:4D:5F;10.0.0.5 10.0.0.6"))
                .containsExactly("00:1A:2B:3C:4D:5E", "00:1A:2B:3C:4D:5F", "10.0.0.5", "10.0.0.6");
        assertThat(AssetIdentityObservationService.splitValues(null)).isEqualTo(List.of());
        assertThat(AssetIdentityObservationService.splitValues(" ")).isEqualTo(List.of());
    }
}
