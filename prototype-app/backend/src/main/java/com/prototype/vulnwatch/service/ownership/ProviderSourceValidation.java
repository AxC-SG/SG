package com.prototype.vulnwatch.service.ownership;

import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import java.net.URI;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * Validation of Entra and Okta source requests (400 on anything unusable). The result carries the non-secret scope that is
 * stored in {@code identity_source.scope_config} and the secret map that is encrypted into {@code credentials_enc}.
 * Nothing here logs or echoes a secret.
 */
final class ProviderSourceValidation {

    /** {@code scope} is stored in clear; {@code secrets} only ever leaves this class encrypted. */
    record Validated(Map<String, Object> scope, Map<String, String> secrets) { }

    private static final Pattern GUID = Pattern.compile("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern DOMAIN = Pattern.compile("(?i)(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}");
    private static final Pattern OKTA_GROUP = Pattern.compile("[A-Za-z0-9_-]{1,64}");
    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----([A-Za-z0-9+/=\\s]+)-----END \\1-----");
    static final int MAX_GROUPS = 200;
    private static final int MAX_SECRET = 4_096;
    private static final int MAX_PEM = 16_384;

    private ProviderSourceValidation() { }

    /** Entra: a tenant GUID or verified domain, a client GUID, and a client secret when {@code secretRequired}. */
    static Validated entra(EntraSourceRequest req, boolean secretRequired) {
        String tenant = required(req.directoryTenantId(), "The directory (tenant) ID");
        if (!GUID.matcher(tenant).matches() && !DOMAIN.matcher(tenant).matches()) {
            throw bad("The directory (tenant) ID must be a GUID or a verified domain name");
        }
        String clientId = required(req.clientId(), "The application (client) ID");
        if (!GUID.matcher(clientId).matches()) throw bad("The application (client) ID must be a GUID");
        Map<String, String> secrets = new LinkedHashMap<>();
        String secret = req.clientSecret() == null || req.clientSecret().isBlank() ? null : req.clientSecret().strip();
        if (secret == null && secretRequired) throw bad("The client secret is required");
        if (secret != null) {
            if (secret.length() > MAX_SECRET) throw bad("The client secret is limited to 4,096 characters");
            secrets.put("clientSecret", secret);
        }
        Map<String, Object> scope = new LinkedHashMap<>();
        scope.put("directoryTenantId", tenant.toLowerCase(Locale.ROOT));
        scope.put("clientId", clientId.toLowerCase(Locale.ROOT));
        scope.put("groupIds", groupIds(req.groupIds(), GUID, "Entra group IDs must be GUIDs"));
        return new Validated(scope, secrets);
    }

    /**
     * Okta: an org URL on Okta's domains (or an allowlisted custom host), a client ID, and, when {@code credentialRequired},
     * exactly one of a private key (PEM) and an API token. Both given is a 400 even when not required.
     */
    static Validated okta(OktaSourceRequest req, boolean credentialRequired, OutboundHostPolicy hostPolicy) {
        String orgUrl = oktaOrgUrl(req.orgUrl(), hostPolicy);
        String clientId = req.clientId() == null || req.clientId().isBlank() ? null : req.clientId().strip();
        if (clientId != null && clientId.length() > 255) throw bad("The client ID is limited to 255 characters");
        boolean hasKey = req.privateKeyPem() != null && !req.privateKeyPem().isBlank();
        boolean hasToken = req.apiToken() != null && !req.apiToken().isBlank();
        if (hasKey && hasToken) throw bad("Provide either a private key or an API token, not both");
        if (!hasKey && !hasToken && credentialRequired) throw bad("Provide a private key or an API token");
        Map<String, String> secrets = new LinkedHashMap<>();
        String authMode = null;
        if (hasKey) {
            if (clientId == null) throw bad("The client ID is required with a private key");
            secrets.put("privateKeyPem", pem(req.privateKeyPem()));
            authMode = "PRIVATE_KEY";
        } else if (hasToken) {
            String token = req.apiToken().strip();
            if (token.length() > MAX_SECRET) throw bad("The API token is limited to 4,096 characters");
            secrets.put("apiToken", token);
            authMode = "API_TOKEN";
        }
        Map<String, Object> scope = new LinkedHashMap<>();
        scope.put("orgUrl", orgUrl);
        if (clientId != null) scope.put("clientId", clientId);
        if (authMode != null) scope.put("authMode", authMode);
        scope.put("groupIds", groupIds(req.groupIds(), OKTA_GROUP, "Okta group IDs may contain only letters, digits, - and _"));
        return new Validated(scope, secrets);
    }

    /**
     * The org URL as {@code https://host}: HTTPS, no user info, port, path or query beyond a trailing slash, no IP literal,
     * and a host under Okta's domains or listed as an Okta host in the additional allowed hosts.
     */
    static String oktaOrgUrl(String value, OutboundHostPolicy hostPolicy) {
        if (value == null || value.isBlank()) throw bad("The Okta org URL is required");
        URI uri;
        try {
            uri = URI.create(value.strip());
        } catch (IllegalArgumentException malformed) {
            throw bad("The Okta org URL is not a valid URL");
        }
        String path = uri.getRawPath();
        if (!"https".equals(uri.getScheme()) || uri.getRawUserInfo() != null || uri.getPort() != -1 || uri.getHost() == null
                || uri.getRawQuery() != null || uri.getRawFragment() != null || (path != null && !path.isEmpty() && !"/".equals(path))) {
            throw bad("Enter only the https Okta org address, for example https://acme.okta.com");
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (host.contains(":") || host.matches("\\d{1,3}(\\.\\d{1,3}){3}") || !hostPolicy.isOktaOrgHost(host)) {
            throw bad("The Okta org URL must be a host under okta.com, oktapreview.com or okta-emea.com, or an allowed custom domain");
        }
        return "https://" + host;
    }

    private static String pem(String value) {
        String pem = value.strip();
        if (pem.length() > MAX_PEM) throw bad("The private key is limited to 16,384 characters");
        var matcher = PEM.matcher(pem);
        if (!matcher.matches()) throw bad("The private key must be a PEM-encoded private key");
        byte[] der;
        try {
            der = Base64.getMimeDecoder().decode(matcher.group(2).replaceAll("\\s", ""));
        } catch (IllegalArgumentException notBase64) {
            throw bad("The private key is not valid PEM");
        }
        if (der.length == 0) throw bad("The private key is not valid PEM");
        if ("PRIVATE KEY".equals(matcher.group(1)) && !pkcs8(der)) throw bad("The private key is not a valid PKCS#8 key");
        return pem;
    }

    private static boolean pkcs8(byte[] der) {
        for (String algorithm : List.of("RSA", "EC")) {
            try {
                KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
                return true;
            } catch (java.security.GeneralSecurityException notThisAlgorithm) {
                // try the next algorithm
            }
        }
        return false;
    }

    private static List<String> groupIds(List<String> requested, Pattern shape, String message) {
        if (requested == null) return List.of();
        LinkedHashSet<String> ids = new LinkedHashSet<>();
        for (String raw : requested) {
            if (raw == null || raw.isBlank()) continue;
            String id = raw.strip();
            if (!shape.matcher(id).matches()) throw bad(message);
            ids.add(shape == GUID ? id.toLowerCase(Locale.ROOT) : id);
        }
        if (ids.size() > MAX_GROUPS) throw bad("At most " + MAX_GROUPS + " groups can be scoped; leave it empty for all groups");
        return new ArrayList<>(ids);
    }

    private static String required(String value, String label) {
        if (value == null || value.isBlank()) throw bad(label + " is required");
        return value.strip();
    }

    private static ResponseStatusException bad(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
