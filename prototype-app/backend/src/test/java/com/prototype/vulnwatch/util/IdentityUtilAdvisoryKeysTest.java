package com.prototype.vulnwatch.util;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** A component's keys must meet advisory targets keyed the way GHSA and OSV name packages. */
class IdentityUtilAdvisoryKeysTest {

    @Test
    void pypiComponentsMatchGhsaPipAndPep503Names() {
        assertThat(IdentityUtil.correlationCoordKeys("pypi", "Llama_Index", "pkg:pypi/llama_index@0.9.1"))
                .contains(IdentityUtil.coordKey("pip", "llama-index"), IdentityUtil.coordKey("pypi", "llama-index"));
    }

    @Test
    void mavenComponentsMatchGroupColonArtifact() {
        assertThat(IdentityUtil.correlationCoordKeys(null, null, "pkg:maven/dev.langchain4j/langchain4j@0.30.0"))
                .contains(IdentityUtil.coordKey("maven", "dev.langchain4j:langchain4j"));
    }

    @Test
    void scopedNpmAndGoModulesMatchTheirFullPath() {
        assertThat(IdentityUtil.correlationCoordKeys(null, null, "pkg:npm/%40anthropic-ai/claude-code@1.0.0"))
                .contains(IdentityUtil.coordKey("npm", "@anthropic-ai/claude-code"));
        assertThat(IdentityUtil.correlationCoordKeys(null, null, "pkg:golang/github.com/ollama/ollama@v0.1.0"))
                .contains(IdentityUtil.coordKey("golang", "github.com/ollama/ollama"),
                        IdentityUtil.coordKey("go", "github.com/ollama/ollama"));
    }

    @Test
    void existingKeysAreKept() {
        assertThat(IdentityUtil.correlationCoordKeys("npm", "lodash", "pkg:npm/lodash@4.17.20"))
                .contains(IdentityUtil.coordKey("npm", "lodash"), IdentityUtil.coordKey("npm", "", "lodash"));
    }

    @Test
    void osvEcosystemsMapToPackageUrlTypes() {
        assertThat(IdentityUtil.purlTypeForOsvEcosystem("PyPI")).isEqualTo("pypi");
        assertThat(IdentityUtil.purlTypeForOsvEcosystem("crates.io")).isEqualTo("cargo");
        assertThat(IdentityUtil.purlTypeForOsvEcosystem("Debian:12")).isNull();
        assertThat(IdentityUtil.purlFullName("pkg:npm/%zz/x")).isNull();
    }
}
