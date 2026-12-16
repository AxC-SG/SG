package com.prototype.vulnwatch.util;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class IdentityUtil {

    private IdentityUtil() {
    }

    public static String normalize(String value) {
        if (value == null) {
            return "";
        }
        return value.trim().toLowerCase(Locale.ROOT);
    }

    public static String normalizePurl(String purl) {
        if (purl == null || purl.isBlank()) {
            return "";
        }
        return purl.trim().toLowerCase(Locale.ROOT);
    }

    public static String normalizeRepoUrl(String repoUrl) {
        String normalized = normalize(repoUrl);
        if (normalized.endsWith(".git")) {
            normalized = normalized.substring(0, normalized.length() - 4);
        }
        if (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }

    public static String coordKey(String ecosystem, String namespace, String packageName) {
        return normalize(ecosystem) + ":" + normalize(namespace) + ":" + normalize(packageName);
    }

    public static String coordKey(String ecosystem, String packageName) {
        return coordKey(ecosystem, "", packageName);
    }

    /**
     * Advisory feeds name ecosystems differently from package URLs: GHSA uses {@code pip}, {@code go},
     * {@code rubygems}; package URLs use {@code pypi}, {@code golang}, {@code gem}. A component's keys
     * carry every advisory spelling of its ecosystem, so a target keyed by any of them matches.
     */
    private static final Map<String, List<String>> ADVISORY_ECOSYSTEM_ALIASES = Map.of(
            "pypi", List.of("pip"),
            "golang", List.of("go"),
            "gem", List.of("rubygems"),
            "cargo", List.of("rust", "crates.io"),
            "composer", List.of("packagist"),
            "hex", List.of("erlang"),
            "github", List.of("actions", "github actions"));

    /** OSV ecosystem names mapped to their package-URL type; unknown names are dropped (null). */
    private static final Map<String, String> OSV_ECOSYSTEM_TO_PURL_TYPE = Map.ofEntries(
            Map.entry("npm", "npm"), Map.entry("pypi", "pypi"), Map.entry("go", "golang"),
            Map.entry("maven", "maven"), Map.entry("crates.io", "cargo"), Map.entry("nuget", "nuget"),
            Map.entry("rubygems", "gem"), Map.entry("packagist", "composer"), Map.entry("pub", "pub"),
            Map.entry("hex", "hex"), Map.entry("github actions", "github"));

    /** The package-URL type for an OSV ecosystem, or null when OSV's ecosystem is not a package ecosystem. */
    public static String purlTypeForOsvEcosystem(String osvEcosystem) {
        String normalized = normalize(osvEcosystem);
        int suffix = normalized.indexOf(':');
        return OSV_ECOSYSTEM_TO_PURL_TYPE.get(suffix < 0 ? normalized : normalized.substring(0, suffix));
    }

    /**
     * The name an advisory uses for a package: Maven {@code group:artifact}, every other ecosystem the
     * full path ({@code @scope/name}, {@code github.com/org/module}); PyPI names follow PEP 503.
     */
    public static String advisoryPackageName(String purlType, String name) {
        String normalized = normalize(name);
        return "pypi".equals(normalize(purlType)) ? normalized.replaceAll("[-_.]+", "-") : normalized;
    }

    public static Set<String> correlationCoordKeys(String ecosystem, String packageName, String purl) {
        Set<String> keys = new HashSet<>();
        String normalizedEcosystem = normalize(ecosystem);
        String normalizedPackage = normalize(packageName);
        var parsed = PurlUtil.parse(purl);
        String purlEcosystem = normalize(parsed.ecosystem());
        String purlPackage = normalize(parsed.packageName());
        String namespace = normalize(parsed.namespace());
        boolean usablePurl = !purlEcosystem.isBlank() && !purlPackage.isBlank()
                && !"unknown".equals(purlEcosystem) && !"unknown".equals(purlPackage);
        if (usablePurl && !namespace.isBlank()) {
            keys.add(coordKey(purlEcosystem, namespace, purlPackage));
            // Provider package coordinates may flatten a namespace into the package
            // name. Retain the namespace in both forms; never add the unscoped name.
            String separator = "maven".equals(purlEcosystem) ? ":" : "/";
            keys.add(coordKey(purlEcosystem, namespace + separator + purlPackage));
        } else {
            if (!normalizedEcosystem.isBlank() && !normalizedPackage.isBlank())
                keys.add(coordKey(normalizedEcosystem, normalizedPackage));
            if (usablePurl) keys.add(coordKey(purlEcosystem, purlPackage));
        }
        if (usablePurl) {
            String fullName = purlFullName(purl);
            addAdvisoryKeys(keys, purlEcosystem, fullName == null ? purlPackage : fullName);
        } else if (!normalizedEcosystem.isBlank() && !normalizedPackage.isBlank()) {
            addAdvisoryKeys(keys, normalizedEcosystem, normalizedPackage);
        }
        return keys;
    }

    private static void addAdvisoryKeys(Set<String> keys, String ecosystem, String name) {
        keys.add(coordKey(ecosystem, name));
        String advisoryName = advisoryPackageName(ecosystem, name);
        keys.add(coordKey(ecosystem, advisoryName));
        for (String alias : ADVISORY_ECOSYSTEM_ALIASES.getOrDefault(ecosystem, List.of())) {
            keys.add(coordKey(alias, name));
            keys.add(coordKey(alias, advisoryName));
        }
    }

    /** {@code pkg:maven/org.apache/log4j@1} gives {@code org.apache:log4j}; {@code pkg:npm/%40a/b} gives {@code @a/b}. */
    static String purlFullName(String purl) {
        if (purl == null || !purl.startsWith("pkg:")) {
            return null;
        }
        String path = purl.substring(4).split("[?#]", 2)[0].split("@", 2)[0];
        String[] parts = path.split("/");
        if (parts.length < 3) {
            return null;
        }
        String separator = "maven".equalsIgnoreCase(parts[0]) ? ":" : "/";
        StringBuilder name = new StringBuilder();
        for (int index = 1; index < parts.length; index++) {
            if (index > 1) {
                name.append(separator);
            }
            try {
                name.append(URLDecoder.decode(parts[index], StandardCharsets.UTF_8));
            } catch (IllegalArgumentException malformed) {
                return null;
            }
        }
        return normalize(name.toString());
    }

    public static String canonicalIdentityKey(String ecosystem, String namespace, String packageName) {
        return "pkg:" + coordKey(ecosystem, namespace, packageName);
    }
}
