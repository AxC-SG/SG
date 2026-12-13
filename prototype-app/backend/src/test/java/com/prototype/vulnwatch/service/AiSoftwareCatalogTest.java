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
    void ordinarySoftwareIsNotAiSoftware() {
        assertThat(AiSoftwareCatalog.classify("npm", "lodash", "pkg:npm/lodash@4.17.21")).isNull();
        assertThat(AiSoftwareCatalog.classify(null, null, null)).isNull();
    }

    @Test
    void filterKeysUseThePep503Form() {
        assertThat(AiSoftwareCatalog.keys()).contains("pypi|llama-index", "*|ollama", "npm|@modelcontextprotocol/sdk");
    }
}
