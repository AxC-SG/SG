package com.prototype.vulnwatch.aisecurity.service;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic grouping keys for AI artifacts (asset dedup requirements §17.2). A group's key never changes for the
 * same thing, so its ID is stable.
 *
 * <ul>
 *   <li>A1 MCP endpoint: {@code https://<lowercase host>[:port]}, the default port dropped (decision D-9).</li>
 *   <li>A2 declared resource: {@code <kind>|<identity kind>|<lowercase value>}, only for {@code DIGEST} and
 *       {@code VERSIONED_IDENTIFIER}; a {@code SOURCE_SCOPED_REF} is unique only inside its source.</li>
 *   <li>A3 model: {@code <provider>/<model>} with the version kept apart, so every version and region of one model
 *       rolls up together.</li>
 * </ul>
 */
public final class AiArtifactGroupKeys {

    /** A model key and the version that was stripped from it (may be null). */
    public record ModelKey(String key, String provider, String model, String version) {
    }

    private static final Pattern HOST_PORT = Pattern.compile("^([a-z0-9.-]+)(?::(\\d{1,5}))?$");
    private static final Pattern BEDROCK_REGION_PREFIX = Pattern.compile("^(?:us|eu|apac|global|us-gov|ca|jp|au)\\.(?=[a-z0-9-]+\\.)");
    private static final Pattern BEDROCK_VERSION = Pattern.compile("^(.+?)(?:-(v\\d+(?::\\d+)?)|:(\\d+))$");

    private AiArtifactGroupKeys() {
    }

    /** The endpoint key from a stored {@code endpointHost} (host or host:port) or a full https URL, or null. */
    public static String mcpEndpoint(String endpoint) {
        if (endpoint == null || endpoint.isBlank()) return null;
        String value = endpoint.trim().toLowerCase(Locale.ROOT);
        if (value.startsWith("https://")) value = value.substring("https://".length());
        else if (value.contains("://")) return null;
        int slash = value.indexOf('/');
        if (slash >= 0) value = value.substring(0, slash);
        if (value.endsWith(".")) value = value.substring(0, value.length() - 1);
        Matcher m = HOST_PORT.matcher(value);
        if (!m.matches() || m.group(1).isEmpty()) return null;
        String port = m.group(2);
        return "https://" + m.group(1) + (port == null || port.equals("443") ? "" : ":" + port);
    }

    /** The declared-resource key, or null for an identity kind that is never grouped across sources. */
    public static String declaredResource(String resourceKind, String identityKind, String identityValue) {
        if (resourceKind == null || identityKind == null || identityValue == null || identityValue.isBlank()) return null;
        if (!identityKind.equals("DIGEST") && !identityKind.equals("VERSIONED_IDENTIFIER")) return null;
        return resourceKind + "|" + identityKind + "|" + identityValue.trim().toLowerCase(Locale.ROOT);
    }

    /**
     * A Bedrock model or inference-profile ID (bare, or an ARN): {@code us.anthropic.claude-3-5-sonnet-20240620-v1:0}
     * becomes {@code anthropic/claude-3-5-sonnet-20240620}, version {@code v1:0}.
     */
    public static ModelKey bedrockModel(String modelId) {
        if (modelId == null || modelId.isBlank()) return null;
        String value = modelId.trim().toLowerCase(Locale.ROOT);
        int slash = value.lastIndexOf('/');
        if (slash >= 0) value = value.substring(slash + 1);
        value = BEDROCK_REGION_PREFIX.matcher(value).replaceFirst("");
        int dot = value.indexOf('.');
        if (dot <= 0 || dot == value.length() - 1) return null;
        String provider = value.substring(0, dot);
        String model = value.substring(dot + 1);
        String version = null;
        Matcher m = BEDROCK_VERSION.matcher(model);
        if (m.matches()) {
            model = m.group(1);
            version = m.group(2) != null ? m.group(2) : m.group(3);
        }
        return new ModelKey(provider + "/" + model, provider, model, version);
    }

    /** An Azure Foundry deployment's model: publisher (else format) and name; the version is kept apart. */
    public static ModelKey azureModel(String publisher, String format, String name, String version) {
        if (name == null || name.isBlank()) return null;
        String provider = publisher != null && !publisher.isBlank() ? publisher : format != null && !format.isBlank() ? format : "unknown";
        provider = provider.trim().toLowerCase(Locale.ROOT).replace(' ', '-');
        String model = name.trim().toLowerCase(Locale.ROOT);
        return new ModelKey(provider + "/" + model, provider, model, version == null || version.isBlank() ? null : version.trim());
    }
}
