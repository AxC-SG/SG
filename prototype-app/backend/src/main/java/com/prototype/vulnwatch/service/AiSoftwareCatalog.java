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
        add(AiSoftwareClass.CODING_AGENT, "github", "anthropics/claude-code-action", "anthropics/claude-code-base-action",
                "openai/codex-action", "google-github-actions/run-gemini-cli");
        add(AiSoftwareClass.CODING_AGENT, "*", "claude", "claude code", "claude desktop", "codex", "cursor",
                "github copilot", "windsurf", "chatgpt", "copilot");
    }

    /**
     * Package ecosystems as inventory components record them. A component in one of these is a package and is
     * matched only by its package entries; any other ecosystem (host software stores the publisher there) is a
     * host application, matched by the {@code *} entries. Without this split, npm's {@code cursor} or
     * {@code codex} packages would count as coding agents.
     */
    public static final Set<String> PACKAGE_ECOSYSTEMS = Set.of("npm", "pypi", "pip", "maven", "golang", "go", "cargo", "rust",
            "crates.io", "nuget", "gem", "rubygems", "composer", "packagist", "hex", "erlang", "pub", "github", "actions",
            "githubactions", "swift", "cocoapods", "conda", "cran", "hackage", "deb", "rpm", "apk", "alpm", "docker", "oci",
            "huggingface", "mlflow", "bitnami", "conan", "generic");

    private AiSoftwareCatalog() { }

    private static void add(AiSoftwareClass type, String ecosystem, String... names) {
        for (String name : names) {
            if ("*".equals(ecosystem)) {
                ENTRIES.put(key(ecosystem, hostKey(name)), type);
            } else {
                ENTRIES.put(key(ecosystem, IdentityUtil.advisoryPackageName(ecosystem, name)), type);
            }
        }
    }

    /**
     * A host application name in the form the host-software normaliser stores it: lowercase words joined by
     * {@code _} ("Claude Desktop" and "claude_desktop" are both {@code claude_desktop}).
     */
    public static String hostKey(String name) {
        if (name == null) return "";
        return name.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "_").replaceAll("^_+|_+$", "");
    }

    /** Whether a component in this ecosystem is host software rather than a package. */
    public static boolean isHostEcosystem(String ecosystem) {
        return !PACKAGE_ECOSYSTEMS.contains(ecosystem == null ? "" : ecosystem.trim().toLowerCase(Locale.ROOT));
    }

    /** The class of a host application by name; null when it is not on the list. */
    public static AiSoftwareClass classifyHost(String name) {
        String key = hostKey(name);
        return key.isEmpty() ? null : ENTRIES.get(key("*", key));
    }

    /**
     * The AI Inventory "AI tools on endpoints" key for host software on the list ({@link #hostKey} of the name), or
     * null for packages and for software that is not on the list.
     */
    public static String endpointToolKey(String ecosystem, String name) {
        return isHostEcosystem(ecosystem) && classifyHost(name) != null ? hostKey(name) : null;
    }

    /** Catalogue host keys ({@code *} entries) in {@link #hostKey} form, for SQL filters over host software. */
    public static Set<String> hostKeys() {
        Set<String> keys = new TreeSet<>();
        for (String key : ENTRIES.keySet()) {
            if (key.startsWith("*|")) keys.add(key.substring(2));
        }
        return keys;
    }

    private static String key(String ecosystem, String name) {
        return ecosystem.toLowerCase(Locale.ROOT) + "|" + name.toLowerCase(Locale.ROOT);
    }

    /** The class of a component, from its package URL first and then its ecosystem and name; null when not AI software. */
    public static AiSoftwareClass classify(String ecosystem, String packageName, String purl) {
        AiSoftwareClass byPurl = classifyPackageUrl(purl);
        if (byPurl != null) {
            return byPurl;
        }
        if (packageName == null || packageName.isBlank()) {
            return null;
        }
        String eco = ecosystem == null ? "" : ecosystem.trim().toLowerCase(Locale.ROOT);
        if (!isHostEcosystem(eco)) {
            return packageMatch(eco, packageName);
        }
        return classifyHost(packageName);
    }

    /** The class from the package URL alone (ecosystem and full name); null for host applications and unparsable URLs. */
    public static AiSoftwareClass classifyPackageUrl(String purl) {
        var parsed = PurlUtil.parse(purl);
        return "unknown".equals(parsed.ecosystem()) ? null : packageMatch(parsed.ecosystem(), fullName(parsed));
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
     * ecosystem and package name against them, and {@code *|name} (in {@link #hostKey} form) against host
     * applications, which are components outside {@link #PACKAGE_ECOSYSTEMS}.
     */
    public static Set<String> keys() {
        return new TreeSet<>(ENTRIES.keySet());
    }

    public static List<String> labels() {
        return java.util.Arrays.stream(AiSoftwareClass.values()).map(AiSoftwareClass::label).toList();
    }
}
