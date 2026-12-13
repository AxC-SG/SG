package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

/** Asset dedup D7: every spelling of a GitHub repository is one application identifier. */
class ApplicationIdentifierNormalizerTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "github:AxC-SG/Scout-Grid",
            "https://github.com/AxC-SG/Scout-Grid",
            "https://github.com/axc-sg/scout-grid.git",
            "https://www.github.com/AxC-SG/Scout-Grid/",
            "git@github.com:AxC-SG/Scout-Grid.git",
            "github.com/AxC-SG/Scout-Grid",
            "  GITHUB:axc-sg/scout-grid  "})
    void githubFormsBecomeOneKey(String identifier) {
        assertThat(ApplicationIdentifierNormalizer.normalize(identifier)).isEqualTo("github:axc-sg/scout-grid");
    }

    @Test
    void otherIdentifiersAreTrimmedAndLowercased() {
        assertThat(ApplicationIdentifierNormalizer.normalize("  Payments-API  ")).isEqualTo("payments-api");
        assertThat(ApplicationIdentifierNormalizer.normalize("https://gitlab.com/Team/App")).isEqualTo("https://gitlab.com/team/app");
        assertThat(ApplicationIdentifierNormalizer.normalize(null)).isNull();
    }
}
