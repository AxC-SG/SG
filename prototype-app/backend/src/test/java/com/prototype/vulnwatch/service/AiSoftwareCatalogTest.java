package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.service.AiSoftwareCatalog.AiSoftwareClass;
import org.junit.jupiter.api.Test;

class AiSoftwareCatalogTest {

    @Test
    void classifiesPackagesByPackageUrl() {
        assertThat(AiSoftwareCatalog.classify(null, null, "pkg:pypi/LiteLLM@1.82.7")).isEqualTo(AiSoftwareClass.AI_GATEWAY);
        assertThat(AiSoftwareCatalog.classify(null, null, "pkg:pypi/llama_index@0.9")).isEqualTo(AiSoftwareClass.AI_FRAMEWORK);
        assertThat(AiSoftwareCatalog.classify(null, null, "pkg:npm/%40modelcontextprotocol/sdk@1.0")).isEqualTo(AiSoftwareClass.MCP);
        assertThat(AiSoftwareCatalog.classify(null, null, "pkg:npm/%40anthropic-ai/claude-code@1.0")).isEqualTo(AiSoftwareClass.CODING_AGENT);
    }

    @Test
    void classifiesHostApplicationsByName() {
        assertThat(AiSoftwareCatalog.classify(null, "Ollama", null)).isEqualTo(AiSoftwareClass.MODEL_SERVING);
        assertThat(AiSoftwareCatalog.classify("", "Cursor", null)).isEqualTo(AiSoftwareClass.CODING_AGENT);
    }

    @Test
    void matchesMultiWordHostApplicationsInTheNormalisedForm() {
        // The host-software normaliser stores the product slug under the publisher's slug as the ecosystem.
        // "github" is also the Actions package ecosystem, so a GitHub-published name is read as a package.
        assertThat(AiSoftwareCatalog.classify("github", "github_copilot", null)).isNull();
        assertThat(AiSoftwareCatalog.classify("anthropic_pbc", "claude_desktop", "pkg:generic/anthropic_pbc/claude_desktop@1.0"))
                .isEqualTo(AiSoftwareClass.CODING_AGENT);
        assertThat(AiSoftwareCatalog.classify("microsoft", "github_copilot", null)).isEqualTo(AiSoftwareClass.CODING_AGENT);
        assertThat(AiSoftwareCatalog.classifyHost("Claude Desktop")).isEqualTo(AiSoftwareClass.CODING_AGENT);
        assertThat(AiSoftwareCatalog.classifyHost("Triton Inference Server")).isEqualTo(AiSoftwareClass.MODEL_SERVING);
        assertThat(AiSoftwareCatalog.hostKeys()).contains("github_copilot", "claude_desktop", "cursor");
    }

    @Test
    void packagesSharingAHostApplicationNameAreNotHostApplications() {
        assertThat(AiSoftwareCatalog.classify("npm", "cursor", "pkg:npm/cursor@0.1.5")).isNull();
        assertThat(AiSoftwareCatalog.classify("npm", "codex", null)).isNull();
        assertThat(AiSoftwareCatalog.classify("pypi", "cursor", null)).isNull();
        assertThat(AiSoftwareCatalog.isHostEcosystem("anysphere")).isTrue();
        assertThat(AiSoftwareCatalog.isHostEcosystem("npm")).isFalse();
        assertThat(AiSoftwareCatalog.endpointToolKey("anthropic_pbc", "claude_desktop")).isEqualTo("claude_desktop");
        assertThat(AiSoftwareCatalog.endpointToolKey("npm", "@anthropic-ai/claude-code")).isNull();
        assertThat(AiSoftwareCatalog.endpointToolKey("igor_pavlov", "7_zip")).isNull();
    }

    @Test
    void ordinarySoftwareIsNotAiSoftware() {
        assertThat(AiSoftwareCatalog.classify("npm", "lodash", "pkg:npm/lodash@4.17.21")).isNull();
        assertThat(AiSoftwareCatalog.classify(null, null, null)).isNull();
    }

    @Test
    void filterKeysUseThePep503Form() {
        assertThat(AiSoftwareCatalog.keys()).contains("pypi|llama-index", "*|ollama", "npm|@modelcontextprotocol/sdk");
    }
}
