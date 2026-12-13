package com.prototype.vulnwatch.util;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

public final class PurlUtil {
    private PurlUtil() {
    }

    public record ParsedPurl(
            String ecosystem,
            String packageName,
            String namespace,
            String version,
            String full
    ) {
    }

    public static ParsedPurl parse(String purl) {
        if (purl == null || purl.isBlank() || !purl.startsWith("pkg:")) {
            return new ParsedPurl("unknown", "unknown", "", null, purl == null ? "" : purl);
        }

        String withoutPrefix = purl.substring(4);

        // BLG-001: Strip qualifiers (?...) and subpath (#...) per PURL spec.
        // The spec structure is: pkg:type/namespace/name@version?qualifiers#subpath
        // Both delimiters are optional but must be stripped before parsing name and version.
        // Previously only '?' was stripped, leaving '#subpath' appended to the version string.
        int queryIndex = withoutPrefix.indexOf('?');
        int hashIndex = withoutPrefix.indexOf('#');
        int stripIndex = -1;
        if (queryIndex >= 0 && hashIndex >= 0) {
            stripIndex = Math.min(queryIndex, hashIndex);
        } else if (queryIndex >= 0) {
            stripIndex = queryIndex;
        } else if (hashIndex >= 0) {
            stripIndex = hashIndex;
        }
        if (stripIndex >= 0) {
            withoutPrefix = withoutPrefix.substring(0, stripIndex);
        }

        // A literal @ may introduce an npm scope. Only an @ after the final path
        // separator is a version delimiter (encoded %40 scopes work as before).
        int versionDelimiter = withoutPrefix.lastIndexOf('@');
        if (versionDelimiter <= withoutPrefix.lastIndexOf('/')) versionDelimiter = -1;
        String left = (versionDelimiter < 0 ? withoutPrefix : withoutPrefix.substring(0, versionDelimiter)).trim();
        // Missing version is unknown, never an invented version zero.
        String version = versionDelimiter >= 0 && versionDelimiter < withoutPrefix.length() - 1
                ? withoutPrefix.substring(versionDelimiter + 1) : null;

        String[] pathParts = left.split("/");
        String ecosystem = pathParts.length > 0 ? pathParts[0].toLowerCase() : "unknown";
        // BLG-001: percent-decode name and namespace so that encoded characters such as
        // %40 (@ sign in scoped npm packages) are resolved to their canonical forms.
        String packageName = pathParts.length > 0
                ? percentDecode(pathParts[pathParts.length - 1].toLowerCase())
                : "unknown";
        String namespace = "";
        if (pathParts.length > 2) {
            namespace = percentDecode(pathParts[pathParts.length - 2].toLowerCase());
        }

        return new ParsedPurl(ecosystem, packageName, namespace, version, purl);
    }

    private static String percentDecode(String value) {
        if (value == null || !value.contains("%")) {
            return value;
        }
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            return value;
        }
    }
}
