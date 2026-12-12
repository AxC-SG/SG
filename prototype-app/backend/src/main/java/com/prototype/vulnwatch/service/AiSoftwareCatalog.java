package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.util.IdentityUtil;
import com.prototype.vulnwatch.util.PurlUtil;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Curated list of the software that makes up or runs AI systems, by class (research note, December 10,
 * section 4). Any inventory component on the list is AI software, whether or not an AI-BOM was uploaded.
 * Package entries match on package-URL type and name; {@code *} entries are host-installed applications
 * (SCCM, Intune, VM Manager) that carry a product name and no ecosystem.
 */
public final class AiSoftwareCatalog {

    public enum AiSoftwareClass {
        AI_GATEWAY("AI gateway or low-code builder"),
        MODEL_SERVING("Model serving or ML platform"),
        AI_FRAMEWORK("AI framework or SDK"),
        VECTOR_DATABASE("Vector database"),
        MCP("MCP server or client"),
        CODING_AGENT("Coding agent or AI desktop app");

        private final String label;
        AiSoftwareClass(String label) { this.label = label; }
        public String label() { return label; }
    }

    private static final Map<String, AiSoftwareClass> ENTRIES = new HashMap<>();

    static {
        add(AiSoftwareClass.AI_GATEWAY, "pypi", "litellm", "langflow", "dify-api", "flowise", "portkey-ai");
        add(AiSoftwareClass.AI_GATEWAY, "npm", "flowise", "@portkey-ai/gateway");
        add(AiSoftwareClass.AI_GATEWAY, "*", "litellm", "langflow", "dify", "flowise");
        add(AiSoftwareClass.MODEL_SERVING, "pypi", "vllm", "ollama", "tritonclient", "text-generation", "ray", "mlflow",
                "kserve", "bentoml", "sglang");
        add(AiSoftwareClass.MODEL_SERVING, "golang", "github.com/ollama/ollama");
        add(AiSoftwareClass.MODEL_SERVING, "*", "ollama", "vllm", "triton inference server", "mlflow");
        add(AiSoftwareClass.AI_FRAMEWORK, "pypi", "langchain", "langchain-core", "langchain-community", "langchain-experimental",
                "llama-index", "llama-index-core", "transformers", "torch", "tensorflow", "keras", "openai", "anthropic",
                "google-generativeai", "google-genai", "huggingface-hub", "sentence-transformers", "crewai", "autogen",
                "pyautogen", "semantic-kernel", "haystack-ai", "onnxruntime", "safetensors", "accelerate", "diffusers",
                "langgraph", "dspy", "instructor", "pydantic-ai");
        add(AiSoftwareClass.AI_FRAMEWORK, "npm", "langchain", "@langchain/core", "@langchain/community", "llamaindex", "openai",
                "@anthropic-ai/sdk", "@google/generative-ai", "@google/genai", "ai", "@huggingface/transformers",
                "@xenova/transformers", "@mastra/core");
        add(AiSoftwareClass.AI_FRAMEWORK, "maven", "dev.langchain4j:langchain4j", "org.springframework.ai:spring-ai-core",
                "com.theokanning.openai-gpt3-java:service");
        add(AiSoftwareClass.AI_FRAMEWORK, "nuget", "microsoft.semantickernel", "azure.ai.openai", "openai");
        add(AiSoftwareClass.VECTOR_DATABASE, "pypi", "qdrant-client", "chromadb", "pymilvus", "weaviate-client", "pgvector",
                "pinecone-client", "pinecone", "lancedb", "faiss-cpu", "faiss-gpu");
        add(AiSoftwareClass.VECTOR_DATABASE, "npm", "@qdrant/js-client-rest", "chromadb", "@zilliz/milvus2-sdk-node",
                "weaviate-client", "@pinecone-database/pinecone");
        add(AiSoftwareClass.VECTOR_DATABASE, "cargo", "qdrant", "lancedb");
        add(AiSoftwareClass.VECTOR_DATABASE, "golang", "github.com/milvus-io/milvus", "github.com/weaviate/weaviate");
        add(AiSoftwareClass.VECTOR_DATABASE, "*", "qdrant", "chroma", "milvus", "weaviate", "pgvector");
        add(AiSoftwareClass.MCP, "pypi", "mcp", "fastmcp", "mcp-server-fetch", "mcp-server-git");
        add(AiSoftwareClass.MCP, "npm", "@modelcontextprotocol/sdk", "mcp-remote", "@modelcontextprotocol/inspector",
                "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-github", "postmark-mcp");
        add(AiSoftwareClass.CODING_AGENT, "npm", "@anthropic-ai/claude-code", "@openai/codex", "@google/gemini-cli");
        add(AiSoftwareClass.CODING_AGENT, "*", "claude", "claude code", "claude desktop", "codex", "cursor",
                "github copilot", "windsurf");
    }

    private AiSoftwareCatalog() { }

    private static void add(AiSoftwareClass type, String ecosystem, String... names) {
        for (String name : names) {
            ENTRIES.put(key(ecosystem, IdentityUtil.advisoryPackageName(ecosystem, name)), type);
        }
    }

    private static String key(String ecosystem, String name) {
        return ecosystem.toLowerCase(Locale.ROOT) + "|" + name.toLowerCase(Locale.ROOT);
    }

    /** The class of a component, from its package URL first and then its ecosystem and name; null when not AI software. */
    public static AiSoftwareClass classify(String ecosystem, String packageName, String purl) {
        var parsed = PurlUtil.parse(purl);
        if (!"unknown".equals(parsed.ecosystem())) {
            AiSoftwareClass match = packageMatch(parsed.ecosystem(), fullName(parsed));
            if (match != null) return match;
        }
        if (packageName == null || packageName.isBlank()) {
            return null;
        }
        String eco = ecosystem == null ? "" : ecosystem.trim().toLowerCase(Locale.ROOT);
        AiSoftwareClass match = eco.isBlank() ? null : packageMatch(eco, packageName);
        return match != null ? match : ENTRIES.get(key("*", packageName.trim()));
    }

    public static AiSoftwareClass classify(InventoryComponent component) {
        return component == null ? null : classify(component.getEcosystem(), component.getPackageName(), component.getPurl());
    }

    private static AiSoftwareClass packageMatch(String ecosystem, String name) {
        return ENTRIES.get(key(ecosystem, IdentityUtil.advisoryPackageName(ecosystem, name)));
    }

    private static String fullName(PurlUtil.ParsedPurl parsed) {
        if (parsed.namespace() == null || parsed.namespace().isBlank()) return parsed.packageName();
        String separator = "maven".equals(parsed.ecosystem()) ? ":" : "/";
        return parsed.namespace() + separator + parsed.packageName();
    }

    /**
     * Catalogue keys as {@code ecosystem|name} (lowercase); the findings filter matches the projection's
     * ecosystem and package name against them, and {@code *|name} against host applications.
     */
    public static Set<String> keys() {
        return new TreeSet<>(ENTRIES.keySet());
    }

    public static List<String> labels() {
        return java.util.Arrays.stream(AiSoftwareClass.values()).map(AiSoftwareClass::label).toList();
    }
}
