package com.prototype.vulnwatch.aisecurity.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Asset dedup requirements §17.2 A1-A3 grouping keys. */
class AiArtifactGroupKeysTest {

    @Test
    void mcpEndpointIsHostAndPortWithCasingAndDefaultsNormalized() {
        assertThat(AiArtifactGroupKeys.mcpEndpoint("MCP.Example.com")).isEqualTo("https://mcp.example.com");
        assertThat(AiArtifactGroupKeys.mcpEndpoint("mcp.example.com:443")).isEqualTo("https://mcp.example.com");
        assertThat(AiArtifactGroupKeys.mcpEndpoint("https://mcp.example.com/sse/")).isEqualTo("https://mcp.example.com");
        assertThat(AiArtifactGroupKeys.mcpEndpoint("mcp.example.com:8443")).isEqualTo("https://mcp.example.com:8443");
        assertThat(AiArtifactGroupKeys.mcpEndpoint("other.example.com")).isNotEqualTo(AiArtifactGroupKeys.mcpEndpoint("mcp.example.com"));
        assertThat(AiArtifactGroupKeys.mcpEndpoint("http://mcp.example.com")).isNull();
        assertThat(AiArtifactGroupKeys.mcpEndpoint(" ")).isNull();
    }

    @Test
    void declaredResourcesGroupOnlyOnGlobalIdentities() {
        assertThat(AiArtifactGroupKeys.declaredResource("MODEL", "DIGEST", "SHA256:ABC"))
                .isEqualTo(AiArtifactGroupKeys.declaredResource("MODEL", "DIGEST", "sha256:abc "));
        assertThat(AiArtifactGroupKeys.declaredResource("MODEL", "VERSIONED_IDENTIFIER", "meta/llama@3")).isNotNull();
        assertThat(AiArtifactGroupKeys.declaredResource("MODEL", "SOURCE_SCOPED_REF", "model-a")).isNull();
        assertThat(AiArtifactGroupKeys.declaredResource("DATASET", "DIGEST", "sha256:abc"))
                .isNotEqualTo(AiArtifactGroupKeys.declaredResource("MODEL", "DIGEST", "sha256:abc"));
    }

    @Test
    void bedrockModelsRollUpAcrossRegionsProfilesAndVersions() {
        AiArtifactGroupKeys.ModelKey base = AiArtifactGroupKeys.bedrockModel("anthropic.claude-3-5-sonnet-20240620-v1:0");
        assertThat(base.key()).isEqualTo("anthropic/claude-3-5-sonnet-20240620");
        assertThat(base.version()).isEqualTo("v1:0");
        assertThat(AiArtifactGroupKeys.bedrockModel("us.anthropic.claude-3-5-sonnet-20240620-v1:0").key()).isEqualTo(base.key());
        assertThat(AiArtifactGroupKeys.bedrockModel(
                "arn:aws:bedrock:eu-west-1::foundation-model/anthropic.claude-3-5-sonnet-20240620-v2:0").key()).isEqualTo(base.key());
        assertThat(AiArtifactGroupKeys.bedrockModel("amazon.titan-text-express-v1").key()).isEqualTo("amazon/titan-text-express");
        assertThat(AiArtifactGroupKeys.bedrockModel("no-provider")).isNull();
    }

    @Test
    void azureModelsUsePublisherAndName() {
        AiArtifactGroupKeys.ModelKey model = AiArtifactGroupKeys.azureModel("OpenAI", "OpenAI", "gpt-4o", "2024-08-06");
        assertThat(model.key()).isEqualTo("openai/gpt-4o");
        assertThat(model.version()).isEqualTo("2024-08-06");
        assertThat(AiArtifactGroupKeys.azureModel(null, "OpenAI", "GPT-4o", null).key()).isEqualTo("openai/gpt-4o");
        assertThat(AiArtifactGroupKeys.azureModel("OpenAI", null, "", "1")).isNull();
    }
}
