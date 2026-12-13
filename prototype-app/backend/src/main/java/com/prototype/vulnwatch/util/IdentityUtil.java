package com.prototype.vulnwatch.util;

import java.util.HashSet;
import java.util.Locale;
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
        return keys;
    }

    public static String canonicalIdentityKey(String ecosystem, String namespace, String packageName) {
        return "pkg:" + coordKey(ecosystem, namespace, packageName);
    }
}
