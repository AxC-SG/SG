package com.prototype.vulnwatch.service.assetidentity;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Linking keys for container images and code repositories (asset dedup requirements §6, §8.3).
 *
 * <ul>
 *   <li>I1: an image is its {@code sha256} digest alone; repository and tag are attributes, so the same image pushed to
 *       two registries is one canonical asset (decision D-7).</li>
 *   <li>R1: a repository is {@code <host>/<owner>/<repo>}: lowercase, no scheme, no {@code .git}, no trailing slash.</li>
 * </ul>
 */
public final class ArtifactIdentityKeys {

    private static final Pattern DIGEST = Pattern.compile("sha256:([0-9a-f]{64})(?![0-9a-f])");
    private static final Pattern GITHUB_SHORT = Pattern.compile("^github:([^/\\s]+)/([^/\\s]+)$");
    private static final Pattern URL_FORM = Pattern.compile(
            "^(?:git\\+)?(?:https?|ssh|git)://(?:[^@/]+@)?([a-z0-9.-]+\\.[a-z]{2,})(?::\\d+)?/([^/\\s]+)/([^/\\s]+?)(?:\\.git)?/*$");
    private static final Pattern SCP_FORM = Pattern.compile(
            "^[a-z0-9._-]+@([a-z0-9.-]+\\.[a-z]{2,}):([^/\\s]+)/([^/\\s]+?)(?:\\.git)?/*$");
    private static final Pattern BARE_FORM = Pattern.compile(
            "^((?:github|gitlab|bitbucket)\\.(?:com|org))/([^/\\s]+)/([^/\\s]+?)(?:\\.git)?/*$");

    private ArtifactIdentityKeys() {
    }

    /** The {@code sha256:<hex>} digest an image identifier carries, or null. */
    public static String imageDigest(String identifier) {
        if (identifier == null) return null;
        Matcher m = DIGEST.matcher(identifier.toLowerCase(Locale.ROOT));
        return m.find() ? "sha256:" + m.group(1) : null;
    }

    /** The normalized repository key of an application identifier, or null when it does not name a repository. */
    public static String repositoryKey(String identifier) {
        if (identifier == null) return null;
        String value = ApplicationIdentifierNormalizer.normalize(identifier);
        Matcher m = GITHUB_SHORT.matcher(value);
        if (m.matches()) return "github.com/" + m.group(1) + "/" + stripGit(m.group(2));
        for (Pattern p : new Pattern[] {URL_FORM, SCP_FORM, BARE_FORM}) {
            m = p.matcher(value);
            if (m.matches()) return host(m.group(1)) + "/" + m.group(2) + "/" + stripGit(m.group(3));
        }
        return null;
    }

    private static String host(String host) {
        return host.startsWith("www.") ? host.substring(4) : host;
    }

    private static String stripGit(String repo) {
        return repo.endsWith(".git") ? repo.substring(0, repo.length() - 4) : repo;
    }
}
