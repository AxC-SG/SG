package com.prototype.vulnwatch.service.assetidentity;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One identifier per application asset (asset dedup D7). The GitHub connector names a repository
 * {@code github:<owner>/<repo>}; a BOM pushed through the API or uploaded for the same repository often names it by URL
 * or with different casing, which made two assets. Every GitHub form becomes {@code github:<owner>/<repo>}; any other
 * identifier is trimmed and lowercased.
 */
public final class ApplicationIdentifierNormalizer {

    private static final Pattern GITHUB = Pattern.compile(
            "^(?:github:|(?:git\\+)?(?:https?://|ssh://git@|git@)?(?:www\\.)?github\\.com[:/])"
                    + "([a-z0-9](?:[a-z0-9-]{0,38}))/([a-z0-9._-]+?)(?:\\.git)?/*$");

    private ApplicationIdentifierNormalizer() {
    }

    public static String normalize(String identifier) {
        if (identifier == null) return null;
        String value = identifier.trim().toLowerCase(Locale.ROOT);
        Matcher github = GITHUB.matcher(value);
        if (github.matches()) {
            return "github:" + github.group(1) + "/" + github.group(2);
        }
        return value;
    }
}
