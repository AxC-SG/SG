package com.prototype.vulnwatch.aisecurity.policy;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.stereotype.Component;

@Component
public class AiSecurityResourceFamilyCatalogue {

    public static final String VERSION = "1.8";

    private static final Map<String, ScopeSemantics> FAMILIES = Map.ofEntries(
            Map.entry("BEDROCK_AGENTS", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_AGENT_VERSIONS", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_AGENT_DEFINITIONS", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_KNOWLEDGE_BASES", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_DATA_SOURCES", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_DATA_STORES", ScopeSemantics.REGIONAL),
            Map.entry("AWS_AGENTCORE_GATEWAYS", ScopeSemantics.REGIONAL),
            Map.entry("AWS_AGENTCORE_GATEWAY_TARGETS", ScopeSemantics.REGIONAL),
            Map.entry("AWS_AGENTCORE_RUNTIMES", ScopeSemantics.REGIONAL),
            Map.entry("AWS_AGENTCORE_HARNESSES", ScopeSemantics.REGIONAL),
            Map.entry("AWS_AGENTCORE_BROWSERS", ScopeSemantics.REGIONAL),
            Map.entry("AWS_AGENTCORE_CODE_INTERPRETERS", ScopeSemantics.REGIONAL),
            Map.entry("AWS_AGENTCORE_MEMORIES", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_GUARDRAILS", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_INVOCATION_LOGGING", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_DEPLOYABLE_MODELS", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_INFERENCE_PROFILES", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_MODEL_CUSTOMIZATION_JOBS", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_PROMPTS", ScopeSemantics.REGIONAL),
            Map.entry("BEDROCK_FLOWS", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_DOMAINS", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_SPACES", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_MODELS", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_MODEL_REGISTRY", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_ENDPOINTS", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_ENDPOINT_CONFIGURATIONS", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_JOBS", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_PIPELINES", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_COMPUTE", ScopeSemantics.REGIONAL),
            Map.entry("SAGEMAKER_EXECUTION_ROLES", ScopeSemantics.ACCOUNT_GLOBAL),
            Map.entry("SAGEMAKER_NETWORKING", ScopeSemantics.REGIONAL),
            Map.entry("LAMBDA_URLS", ScopeSemantics.REGIONAL),
            Map.entry("S3_EXPOSURE", ScopeSemantics.REGIONAL),
            Map.entry("S3_ENCRYPTION", ScopeSemantics.REGIONAL),
            Map.entry("AWS_VECTOR_STORES", ScopeSemantics.REGIONAL),
            Map.entry("AWS_VECTOR_STORE_ACCESS", ScopeSemantics.REGIONAL),
            Map.entry("AWS_MACIE_PII", ScopeSemantics.REGIONAL),
            Map.entry("IAM_GLOBAL", ScopeSemantics.ACCOUNT_GLOBAL),
            Map.entry("AZURE_AI_ACCOUNTS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_FOUNDRY_PROJECTS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_FOUNDRY_DEPLOYMENTS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_RAI_POLICIES", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_FOUNDRY_AGENTS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_FOUNDRY_AGENT_TOOLS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_ML_WORKSPACES", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_ML_MODELS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_ML_ENDPOINTS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_ML_DEPLOYMENTS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_ML_COMPUTE", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_ML_JOBS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_ML_PIPELINES", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_SEARCH_SERVICES", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_SEARCH_INDEXES", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_SEARCH_SKILLSETS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_SEARCH_INDEXERS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_SEARCH_DATA_SOURCES", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_SEARCH_KNOWLEDGE_BASES", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_SEARCH_KNOWLEDGE_SOURCES", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_BOT_SERVICES", ScopeSemantics.ACCOUNT_GLOBAL),
            Map.entry("AZURE_BOT_CHANNELS", ScopeSemantics.ACCOUNT_GLOBAL),
            Map.entry("AZURE_BOT_IDENTITIES", ScopeSemantics.ACCOUNT_GLOBAL),
            Map.entry("AZURE_DIAGNOSTIC_SETTINGS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_RBAC_GLOBAL", ScopeSemantics.ACCOUNT_GLOBAL),
            Map.entry("AZURE_RBAC_ASSIGNMENTS", ScopeSemantics.REGIONAL),
            Map.entry("AZURE_PURVIEW_CLASSIFICATION", ScopeSemantics.REGIONAL));

    public Optional<String> requiredRegion(String resourceFamily, String artifactRegion) {
        ScopeSemantics semantics = FAMILIES.get(resourceFamily);
        if (semantics == null) {
            return Optional.empty();
        }
        return Optional.of(semantics == ScopeSemantics.ACCOUNT_GLOBAL ? "GLOBAL" : artifactRegion);
    }

    public boolean isKnown(String resourceFamily) {
        return FAMILIES.containsKey(resourceFamily);
    }

    public Set<String> familiesForProvider(String provider) {
        String prefix = "AZURE".equalsIgnoreCase(provider) ? "AZURE_" : null;
        Set<String> result = new TreeSet<>();
        for (String family : FAMILIES.keySet()) {
            if ((prefix != null && family.startsWith(prefix))
                    || (prefix == null && !family.startsWith("AZURE_"))) {
                result.add(family);
            }
        }
        return Set.copyOf(result);
    }

    enum ScopeSemantics {
        ACCOUNT_GLOBAL,
        REGIONAL
    }
}
