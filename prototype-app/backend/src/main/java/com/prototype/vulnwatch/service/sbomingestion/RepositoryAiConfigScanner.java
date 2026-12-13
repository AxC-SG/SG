package com.prototype.vulnwatch.service.sbomingestion;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the AI tool configuration a repository commits (MCP server definitions for Claude Code, Cursor and Codex,
 * and GitHub Actions workflows) and names the packages they run (Phase 2a, December 12, 2026). Only an exact
 * version is assessable: {@code @latest}, ranges, branches, floating tags ({@code v1}) and bare commit SHAs are
 * reported as not assessed, because a guessed version would match advisories it should not.
 */
public final class RepositoryAiConfigScanner {

    public enum Kind { MCP_SERVER, WORKFLOW_ACTION }

    /** How the declaration pins what runs. Only {@link #EXACT_VERSION}, {@link #TAG} and {@link #SHA_WITH_VERSION_COMMENT} carry a version. */
    public enum Pinning {
        EXACT_VERSION,
        TAG,
        SHA_WITH_VERSION_COMMENT,
        SHA,
        FLOATING_TAG,
        UNPINNED
    }

    /** One package a configuration file runs; {@code version} and {@code purl} are null when it is not assessable. */
    public record Declaration(
            Kind kind,
            String file,
            String ecosystem,
            String name,
            String version,
            String purl,
            Pinning pinning,
            String reference
    ) {
        public boolean assessable() {
            return version != null;
        }
    }

    public static final List<String> MCP_CONFIG_PATHS =
            List.of(".mcp.json", ".claude/settings.json", ".cursor/mcp.json", ".codex/config.toml");

    private static final Pattern WORKFLOW_PATH = Pattern.compile("^\\.github/workflows/[^/]+\\.ya?ml$");
    private static final Pattern USES_LINE = Pattern.compile(
            "^\\s*(?:-\\s*)?uses:\\s*['\"]?([^'\"\\s#]+)['\"]?\\s*(?:#\\s*(\\S+).*)?$");
    private static final Pattern EXACT_VERSION = Pattern.compile("^v?(\\d+\\.\\d+\\.\\d+(?:[-+.][0-9A-Za-z.+-]*)?)$");
    private static final Pattern FLOATING_TAG = Pattern.compile("^v?\\d+(?:\\.\\d+)?$");
    private static final Pattern COMMIT_SHA = Pattern.compile("^[0-9a-f]{40}$");
    private static final Pattern PYPI_SPEC = Pattern.compile("^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\\[[^\\]]*\\])?(?:(==|@)(.+))?$");
    private static final Pattern TOML_SECTION = Pattern.compile("^\\[\\s*mcp_servers\\.([^\\]]+?)\\s*\\]\\s*$");
    private static final Pattern TOML_STRING = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"|'([^']*)'");

    private RepositoryAiConfigScanner() { }

    /** Paths the scan reads: the MCP configuration files and top-level workflow files. */
    public static boolean isScannedPath(String path) {
        if (path == null) {
            return false;
        }
        return MCP_CONFIG_PATHS.contains(path) || WORKFLOW_PATH.matcher(path).matches();
    }

    public static List<Declaration> scan(String path, String content, ObjectMapper objectMapper) {
        if (path == null || content == null) {
            return List.of();
        }
        if (WORKFLOW_PATH.matcher(path).matches()) {
            return scanWorkflow(path, content);
        }
        if (path.endsWith(".toml")) {
            return scanCodexToml(path, content);
        }
        if (MCP_CONFIG_PATHS.contains(path)) {
            return scanMcpJson(path, content, objectMapper);
        }
        return List.of();
    }

    // ── MCP server definitions ─────────────────────────────────────────────

    private static List<Declaration> scanMcpJson(String path, String content, ObjectMapper objectMapper) {
        JsonNode root;
        try {
            root = objectMapper.readTree(content);
        } catch (Exception malformed) {
            return List.of();
        }
        List<Declaration> declarations = new ArrayList<>();
        JsonNode servers = root == null ? null : root.path("mcpServers");
        if (servers == null || !servers.isObject()) {
            return declarations;
        }
        for (Map.Entry<String, JsonNode> server : servers.properties()) {
            List<String> argv = new ArrayList<>();
            argv.add(server.getValue().path("command").asText(""));
            for (JsonNode arg : server.getValue().path("args")) {
                argv.add(arg.asText(""));
            }
            Declaration declaration = fromCommand(path, server.getKey(), argv);
            if (declaration != null) {
                declarations.add(declaration);
            }
        }
        return declarations;
    }

    /**
     * Codex keeps MCP servers in TOML tables {@code [mcp_servers.<name>]} with {@code command} and {@code args}
     * keys. Only those keys are read, so a small line reader is enough and no TOML library is needed.
     */
    private static List<Declaration> scanCodexToml(String path, String content) {
        List<Declaration> declarations = new ArrayList<>();
        String server = null;
        String command = null;
        List<String> args = new ArrayList<>();
        StringBuilder pendingArray = null;
        for (String rawLine : content.split("\\R")) {
            String line = stripTomlComment(rawLine).trim();
            if (pendingArray != null) {
                pendingArray.append(' ').append(line);
                if (line.contains("]")) {
                    args = tomlStrings(pendingArray.toString());
                    pendingArray = null;
                }
                continue;
            }
            if (line.startsWith("[")) {
                addTomlServer(declarations, path, server, command, args);
                Matcher section = TOML_SECTION.matcher(line);
                server = section.matches() ? section.group(1).replace("\"", "").trim() : null;
                command = null;
                args = new ArrayList<>();
                continue;
            }
            if (server == null || !line.contains("=")) {
                continue;
            }
            String key = line.substring(0, line.indexOf('=')).trim();
            String value = line.substring(line.indexOf('=') + 1).trim();
            if ("command".equals(key)) {
                List<String> values = tomlStrings(value);
                command = values.isEmpty() ? null : values.get(0);
            } else if ("args".equals(key)) {
                if (value.startsWith("[") && !value.contains("]")) {
                    pendingArray = new StringBuilder(value);
                } else {
                    args = tomlStrings(value);
                }
            }
        }
        addTomlServer(declarations, path, server, command, args);
        return declarations;
    }

    private static void addTomlServer(List<Declaration> declarations, String path, String server, String command, List<String> args) {
        if (server == null || command == null) {
            return;
        }
        List<String> argv = new ArrayList<>();
        argv.add(command);
        argv.addAll(args);
        Declaration declaration = fromCommand(path, server, argv);
        if (declaration != null) {
            declarations.add(declaration);
        }
    }

    private static String stripTomlComment(String line) {
        boolean inDouble = false;
        boolean inSingle = false;
        for (int index = 0; index < line.length(); index++) {
            char c = line.charAt(index);
            if (c == '"' && !inSingle && (index == 0 || line.charAt(index - 1) != '\\')) inDouble = !inDouble;
            else if (c == '\'' && !inDouble) inSingle = !inSingle;
            else if (c == '#' && !inDouble && !inSingle) return line.substring(0, index);
        }
        return line;
    }

    private static List<String> tomlStrings(String value) {
        List<String> strings = new ArrayList<>();
        Matcher matcher = TOML_STRING.matcher(value);
        while (matcher.find()) {
            strings.add(matcher.group(1) != null ? matcher.group(1).replace("\\\"", "\"").replace("\\\\", "\\") : matcher.group(2));
        }
        return strings;
    }

    /**
     * The package a server command launches: {@code npx}/{@code bunx} run an npm package, {@code uvx} and
     * {@code pipx run} a PyPI package. A wrapper such as {@code cmd /c npx …} is followed to the launcher.
     * Other commands (docker, a local binary) are not packages and are skipped.
     */
    static Declaration fromCommand(String path, String server, List<String> argv) {
        for (int index = 0; index < argv.size(); index++) {
            String launcher = launcherName(argv.get(index));
            List<String> rest = argv.subList(index + 1, argv.size());
            switch (launcher) {
                case "npx", "bunx" -> {
                    String spec = npmSpec(rest);
                    return spec == null ? null : npmDeclaration(path, server, spec);
                }
                case "uvx" -> {
                    String spec = pypiSpec(rest, List.of("--with", "--python", "-p", "--index-url", "--extra-index-url"));
                    return spec == null ? null : pypiDeclaration(path, server, spec);
                }
                case "pipx" -> {
                    if (!rest.isEmpty() && "run".equals(rest.get(0))) {
                        String spec = pypiSpec(rest.subList(1, rest.size()), List.of("--python", "--pip-args", "--index-url"));
                        return spec == null ? null : pypiDeclaration(path, server, spec);
                    }
                    return null;
                }
                default -> { }
            }
        }
        return null;
    }

    private static String launcherName(String command) {
        if (command == null) {
            return "";
        }
        String name = command.trim().replace('\\', '/');
        name = name.substring(name.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        return name.endsWith(".cmd") || name.endsWith(".exe") ? name.substring(0, name.length() - 4) : name;
    }

    private static String npmSpec(List<String> args) {
        for (int index = 0; index < args.size(); index++) {
            String arg = args.get(index);
            if (arg.startsWith("--package=")) {
                return arg.substring("--package=".length());
            }
            if (("-p".equals(arg) || "--package".equals(arg)) && index + 1 < args.size()) {
                return args.get(index + 1);
            }
            if (!arg.startsWith("-") && !arg.isBlank()) {
                return arg;
            }
        }
        return null;
    }

    private static String pypiSpec(List<String> args, List<String> optionsWithValue) {
        for (int index = 0; index < args.size(); index++) {
            String arg = args.get(index);
            if (arg.startsWith("--from=")) {
                return arg.substring("--from=".length());
            }
            if ("--from".equals(arg) && index + 1 < args.size()) {
                return args.get(index + 1);
            }
            if (optionsWithValue.contains(arg)) {
                index++;
                continue;
            }
            if (!arg.startsWith("-") && !arg.isBlank()) {
                return arg;
            }
        }
        return null;
    }

    private static Declaration npmDeclaration(String path, String server, String spec) {
        String trimmed = spec.trim();
        int versionAt = trimmed.lastIndexOf('@');
        String name = versionAt > 0 ? trimmed.substring(0, versionAt) : trimmed;
        String requested = versionAt > 0 ? trimmed.substring(versionAt + 1) : null;
        if (name.isBlank() || name.startsWith(".") || name.startsWith("/") || name.contains(":")) {
            return null;
        }
        name = name.toLowerCase(Locale.ROOT);
        String version = exactVersion(requested);
        String purl = version == null ? null : "pkg:npm/" + name.replace("@", "%40") + "@" + version;
        return new Declaration(Kind.MCP_SERVER, path, "npm", name, version, purl,
                version == null ? Pinning.UNPINNED : Pinning.EXACT_VERSION, server + ": " + trimmed);
    }

    private static Declaration pypiDeclaration(String path, String server, String spec) {
        Matcher matcher = PYPI_SPEC.matcher(spec.trim());
        if (!matcher.matches()) {
            return null;
        }
        String name = matcher.group(1).toLowerCase(Locale.ROOT);
        String version = exactVersion(matcher.group(3));
        String purl = version == null ? null : "pkg:pypi/" + name + "@" + version;
        return new Declaration(Kind.MCP_SERVER, path, "pypi", name, version, purl,
                version == null ? Pinning.UNPINNED : Pinning.EXACT_VERSION, server + ": " + spec.trim());
    }

    private static String exactVersion(String requested) {
        if (requested == null) {
            return null;
        }
        Matcher matcher = EXACT_VERSION.matcher(requested.trim());
        return matcher.matches() ? matcher.group(1) : null;
    }

    // ── GitHub Actions workflows ───────────────────────────────────────────

    /**
     * Reads {@code uses:} lines rather than parsing YAML so the trailing {@code # v1.2.3} comment that pinning
     * tools write after a commit SHA is kept. Local ({@code ./}) and container ({@code docker://}) steps are skipped.
     */
    private static List<Declaration> scanWorkflow(String path, String content) {
        List<Declaration> declarations = new ArrayList<>();
        for (String line : content.split("\\R")) {
            Matcher matcher = USES_LINE.matcher(line);
            if (!matcher.matches()) {
                continue;
            }
            Declaration declaration = actionDeclaration(path, matcher.group(1), matcher.group(2));
            if (declaration != null) {
                declarations.add(declaration);
            }
        }
        return declarations;
    }

    static Declaration actionDeclaration(String path, String uses, String comment) {
        if (uses.startsWith("./") || uses.startsWith("docker://") || !uses.contains("@")) {
            return null;
        }
        String target = uses.substring(0, uses.lastIndexOf('@'));
        String ref = uses.substring(uses.lastIndexOf('@') + 1);
        String[] segments = target.split("/");
        if (segments.length < 2 || segments[0].isBlank() || segments[1].isBlank()) {
            return null;
        }
        // A subpath action (owner/repo/path) is released with its repository.
        String name = (segments[0] + "/" + segments[1]).toLowerCase(Locale.ROOT);
        String version;
        Pinning pinning;
        if (COMMIT_SHA.matcher(ref).matches()) {
            version = exactVersion(comment);
            pinning = version == null ? Pinning.SHA : Pinning.SHA_WITH_VERSION_COMMENT;
        } else if ((version = exactVersion(ref)) != null) {
            pinning = Pinning.TAG;
        } else {
            pinning = FLOATING_TAG.matcher(ref).matches() ? Pinning.FLOATING_TAG : Pinning.UNPINNED;
        }
        String purl = version == null ? null : "pkg:github/" + name + "@" + version;
        return new Declaration(Kind.WORKFLOW_ACTION, path, "github", name, version, purl, pinning, uses);
    }
}
