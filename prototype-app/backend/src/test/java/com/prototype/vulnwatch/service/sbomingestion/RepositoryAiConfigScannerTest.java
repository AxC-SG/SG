package com.prototype.vulnwatch.service.sbomingestion;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.service.AiSoftwareCatalog;
import com.prototype.vulnwatch.service.sbomingestion.RepositoryAiConfigScanner.Declaration;
import com.prototype.vulnwatch.service.sbomingestion.RepositoryAiConfigScanner.Kind;
import com.prototype.vulnwatch.service.sbomingestion.RepositoryAiConfigScanner.Pinning;
import java.util.List;
import org.junit.jupiter.api.Test;

class RepositoryAiConfigScannerTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void scansOnlyMcpConfigFilesAndTopLevelWorkflows() {
        assertTrue(RepositoryAiConfigScanner.isScannedPath(".mcp.json"));
        assertTrue(RepositoryAiConfigScanner.isScannedPath(".claude/settings.json"));
        assertTrue(RepositoryAiConfigScanner.isScannedPath(".cursor/mcp.json"));
        assertTrue(RepositoryAiConfigScanner.isScannedPath(".codex/config.toml"));
        assertTrue(RepositoryAiConfigScanner.isScannedPath(".github/workflows/ci.yml"));
        assertTrue(RepositoryAiConfigScanner.isScannedPath(".github/workflows/review.yaml"));
        assertFalse(RepositoryAiConfigScanner.isScannedPath(".github/workflows/nested/ci.yml"));
        assertFalse(RepositoryAiConfigScanner.isScannedPath("packages/app/.mcp.json"));
        assertFalse(RepositoryAiConfigScanner.isScannedPath(null));
    }

    @Test
    void mcpJsonNpxAndUvxServersBecomePackages() {
        String json = """
                {"mcpServers": {
                  "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"]},
                  "fetch": {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]},
                  "remote": {"command": "npx", "args": ["mcp-remote@latest", "https://example.test/mcp"]},
                  "local": {"command": "node", "args": ["./server.js"]},
                  "windows": {"command": "cmd", "args": ["/c", "npx", "--yes", "--package=postmark-mcp@1.0.16", "postmark"]}
                }}
                """;

        List<Declaration> found = RepositoryAiConfigScanner.scan(".mcp.json", json, objectMapper);

        assertEquals(4, found.size());
        Declaration github = found.get(0);
        assertEquals(Kind.MCP_SERVER, github.kind());
        assertEquals("npm", github.ecosystem());
        assertEquals("@modelcontextprotocol/server-github", github.name());
        assertEquals("2025.4.8", github.version());
        assertEquals("pkg:npm/%40modelcontextprotocol/server-github@2025.4.8", github.purl());
        assertEquals(Pinning.EXACT_VERSION, github.pinning());
        assertEquals(AiSoftwareCatalog.AiSoftwareClass.MCP, AiSoftwareCatalog.classifyPackageUrl(github.purl()));

        Declaration fetch = found.get(1);
        assertEquals("pypi", fetch.ecosystem());
        assertEquals("pkg:pypi/mcp-server-fetch@2025.4.7", fetch.purl());

        Declaration remote = found.get(2);
        assertEquals("mcp-remote", remote.name());
        assertFalse(remote.assessable(), "@latest is never given a version");
        assertNull(remote.purl());
        assertEquals(Pinning.UNPINNED, remote.pinning());

        assertEquals("pkg:npm/postmark-mcp@1.0.16", found.get(3).purl());
    }

    @Test
    void npmRangesAndBareNamesAreNotAssessed() {
        assertFalse(RepositoryAiConfigScanner.fromCommand("f", "s", List.of("npx", "-y", "@scope/server@^1.2.0")).assessable());
        Declaration bare = RepositoryAiConfigScanner.fromCommand("f", "s", List.of("npx", "@scope/server"));
        assertEquals("@scope/server", bare.name());
        assertFalse(bare.assessable());
        assertNull(RepositoryAiConfigScanner.fromCommand("f", "s", List.of("docker", "run", "image")));
    }

    @Test
    void uvxFromOptionAndExtrasAreRead() {
        Declaration from = RepositoryAiConfigScanner.fromCommand("f", "s",
                List.of("uvx", "--python", "3.12", "--from", "mcp-server-git[cli]==0.6.2", "mcp-server-git"));
        assertEquals("pkg:pypi/mcp-server-git@0.6.2", from.purl());
        Declaration at = RepositoryAiConfigScanner.fromCommand("f", "s", List.of("uvx", "Fastmcp@2.3.4"));
        assertEquals("pkg:pypi/fastmcp@2.3.4", at.purl());
        assertFalse(RepositoryAiConfigScanner.fromCommand("f", "s", List.of("uvx", "mcp-server-fetch")).assessable());
        assertEquals("pkg:pypi/mcp@1.9.0",
                RepositoryAiConfigScanner.fromCommand("f", "s", List.of("pipx", "run", "mcp==1.9.0")).purl());
    }

    @Test
    void codexTomlServersAreRead() {
        String toml = """
                model = "o3"

                [mcp_servers.github]
                command = "npx" # launcher
                args = [
                  "-y",
                  "@modelcontextprotocol/server-github@2025.4.8",
                ]

                [mcp_servers."fetch"]
                command = 'uvx'
                args = ["mcp-server-fetch==2025.4.7"]

                [profiles.fast]
                command = "npx"
                args = ["ignored@1.0.0"]
                """;

        List<Declaration> found = RepositoryAiConfigScanner.scan(".codex/config.toml", toml, objectMapper);

        assertEquals(2, found.size());
        assertEquals("pkg:npm/%40modelcontextprotocol/server-github@2025.4.8", found.get(0).purl());
        assertTrue(found.get(0).reference().startsWith("github: "));
        assertEquals("pkg:pypi/mcp-server-fetch@2025.4.7", found.get(1).purl());
    }

    @Test
    void workflowActionsRecordHowTheyArePinned() {
        String workflow = """
                jobs:
                  review:
                    steps:
                      - uses: actions/checkout@v4
                      - uses: anthropics/claude-code-action@v1.0.3
                      - name: codex
                        uses: "openai/codex-action@0123456789abcdef0123456789abcdef01234567" # v1.2.0
                      - uses: github/codeql-action/init@0123456789abcdef0123456789abcdef01234567
                      - uses: some/action@main
                      - uses: ./.github/actions/local
                      - uses: docker://alpine:3
                """;

        List<Declaration> found = RepositoryAiConfigScanner.scan(".github/workflows/review.yml", workflow, objectMapper);

        assertEquals(5, found.size());
        assertEquals(Pinning.FLOATING_TAG, found.get(0).pinning());
        assertFalse(found.get(0).assessable());

        Declaration claude = found.get(1);
        assertEquals(Kind.WORKFLOW_ACTION, claude.kind());
        assertEquals("pkg:github/anthropics/claude-code-action@1.0.3", claude.purl());
        assertEquals(Pinning.TAG, claude.pinning());
        assertEquals(AiSoftwareCatalog.AiSoftwareClass.CODING_AGENT, AiSoftwareCatalog.classifyPackageUrl(claude.purl()));

        Declaration codex = found.get(2);
        assertEquals(Pinning.SHA_WITH_VERSION_COMMENT, codex.pinning());
        assertEquals("pkg:github/openai/codex-action@1.2.0", codex.purl());

        Declaration codeql = found.get(3);
        assertEquals("github/codeql-action", codeql.name());
        assertEquals(Pinning.SHA, codeql.pinning());
        assertFalse(codeql.assessable());

        assertEquals(Pinning.UNPINNED, found.get(4).pinning());
    }

    @Test
    void malformedJsonYieldsNothing() {
        assertTrue(RepositoryAiConfigScanner.scan(".mcp.json", "{not json", objectMapper).isEmpty());
        assertTrue(RepositoryAiConfigScanner.scan(".claude/settings.json", "{\"permissions\":{}}", objectMapper).isEmpty());
    }
}
