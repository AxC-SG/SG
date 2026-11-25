package com.prototype.vulnwatch.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.prototype.vulnwatch.client.http.OutboundFailureContext;
import com.prototype.vulnwatch.client.http.OutboundFailureDecision;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicy;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;

/**
 * Okta reads of users, groups and group members for the Okta directory sync. Every call goes through
 * {@link OutboundHttpClient} with a per-request egress check, {@link OutboundHostPolicy#validateOkta}: HTTPS, a host equal
 * to the source's stored org host that is itself an Okta org host, and public addresses only. Redirects are never followed,
 * and every {@code Link: rel="next"} header is revalidated against the org host before it is followed. The client keeps no
 * state. Tokens, keys and response bodies are never logged or placed in an exception message.
 *
 * <p>Authentication is an OAuth service app with private-key JWT client assertion (scopes {@code okta.users.read} and
 * {@code okta.groups.read}) or an SSWS API token, whichever credential is stored.
 */
@Component
public class OktaDirectoryClient {

    public static final String PROVIDER_KEY = "okta";
    public static final String SCOPES = "okta.users.read okta.groups.read";
    static final int PAGE_LIMIT = 200;
    /** Back off when fewer than this share of the rate-limit window remains. */
    static final double LOW_REMAINING_SHARE = 0.10;
    private static final Pattern NEXT_LINK = Pattern.compile("<([^>]+)>\\s*;\\s*rel=\"next\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_-]{1,64}");

    private final OutboundHttpClient http;
    private final OutboundPolicyFactory policies;
    private final OutboundHostPolicy hostPolicy;
    private final ObjectMapper objectMapper;
    private final LongSupplier nowMs;
    private final Sleeper sleeper;

    @Autowired
    public OktaDirectoryClient(OutboundHttpClient http, OutboundPolicyFactory policies, OutboundHostPolicy hostPolicy, ObjectMapper objectMapper) {
        this(http, policies, hostPolicy, objectMapper, System::currentTimeMillis, millis -> {
            if (millis > 0L) Thread.sleep(millis);
        });
    }

    OktaDirectoryClient(OutboundHttpClient http, OutboundPolicyFactory policies, OutboundHostPolicy hostPolicy, ObjectMapper objectMapper,
                        LongSupplier nowMs, Sleeper sleeper) {
        this.http = http;
        this.policies = policies;
        this.hostPolicy = hostPolicy;
        this.objectMapper = objectMapper;
        this.nowMs = nowMs;
        this.sleeper = sleeper;
    }

    @FunctionalInterface
    interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    /** The org and the credential. Exactly one of {@code privateKeyPem} and {@code apiToken} is set. Secrets never appear in {@link #toString()}. */
    public record Credentials(String orgUrl, String clientId, String privateKeyPem, String apiToken) {
        public String orgHost() {
            return URI.create(orgUrl).getHost().toLowerCase(Locale.ROOT);
        }

        @Override
        public String toString() {
            return "Credentials[redacted]";
        }
    }

    /** One page of items and the next page's link, when the response had one. */
    public record OktaPage(List<JsonNode> items, String next) { }

    // ----- start URLs and link validation ---------------------------------------------------------------------

    /** The users list; {@code updatedSince} (ISO-8601) limits it to users changed after that instant, and includes deprovisioned users. */
    public static String usersStartUrl(String orgUrl, String updatedSince) {
        String url = orgUrl + "/api/v1/users?limit=" + PAGE_LIMIT;
        if (updatedSince == null) return url;
        return url + "&search=" + URLEncoder.encode("lastUpdated gt \"" + updatedSince + "\"", StandardCharsets.UTF_8).replace("+", "%20");
    }

    public static String groupsStartUrl(String orgUrl) {
        return orgUrl + "/api/v1/groups?limit=" + PAGE_LIMIT;
    }

    public static String groupMembersStartUrl(String orgUrl, String groupId) {
        if (groupId == null || !ID.matcher(groupId).matches()) throw new IllegalArgumentException("Unusable Okta group id");
        return orgUrl + "/api/v1/groups/" + groupId + "/users?limit=" + PAGE_LIMIT;
    }

    /** Whether {@code id} is safe to put in a path. */
    public static boolean isId(String id) {
        return id != null && ID.matcher(id).matches();
    }

    /** Whether {@code link} is an https link on exactly the org's host, with no user info and no unusual port. */
    public boolean isOrgLink(String orgHost, String link) {
        if (link == null || orgHost == null) return false;
        try {
            URI uri = URI.create(link);
            String host = uri.getHost() == null ? null : uri.getHost().toLowerCase(Locale.ROOT);
            return "https".equalsIgnoreCase(uri.getScheme()) && uri.getRawUserInfo() == null && orgHost.equalsIgnoreCase(host)
                    && hostPolicy.isOktaOrgHost(host) && (uri.getPort() == -1 || uri.getPort() == 443);
        } catch (IllegalArgumentException malformed) {
            return false;
        }
    }

    // ----- calls ----------------------------------------------------------------------------------------------

    /** The {@code Authorization} header value: {@code SSWS <token>}, or {@code Bearer <token>} from the private-key JWT flow. */
    public String authorization(Credentials credentials) {
        if (credentials.apiToken() != null && !credentials.apiToken().isBlank()) return "SSWS " + credentials.apiToken();
        String tokenUrl = credentials.orgUrl() + "/oauth2/v1/token";
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "client_credentials");
        form.add("scope", SCOPES);
        form.add("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        form.add("client_assertion", assertion(credentials, tokenUrl));
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        headers.setAccept(List.of(MediaType.APPLICATION_JSON));
        ResponseEntity<String> response = send(credentials, tokenUrl, HttpMethod.POST, new HttpEntity<>(form, headers), "Okta sign-in");
        String token;
        try {
            token = objectMapper.readTree(response.getBody()).path("access_token").asText(null);
        } catch (Exception malformed) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, "Okta sign-in returned malformed JSON");
        }
        if (token == null || token.isBlank()) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, "Okta sign-in returned no access token");
        }
        return "Bearer " + token;
    }

    /** Reads one page. {@code url} must be on the org's host. A next link on any other host fails the read. */
    public OktaPage page(Credentials credentials, String authorization, String url, String operation) {
        if (!isOrgLink(credentials.orgHost(), url)) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, operation + " used a link outside the Okta org");
        }
        HttpHeaders headers = new HttpHeaders();
        headers.set(HttpHeaders.AUTHORIZATION, authorization);
        headers.setAccept(List.of(MediaType.APPLICATION_JSON));
        ResponseEntity<String> response = send(credentials, url, HttpMethod.GET, new HttpEntity<Void>(headers), operation);
        JsonNode body;
        try {
            body = objectMapper.readTree(response.getBody());
        } catch (Exception malformed) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, operation + " returned malformed JSON");
        }
        if (!body.isArray()) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, operation + " returned no array");
        }
        List<JsonNode> items = new ArrayList<>(body.size());
        body.forEach(items::add);
        String next = nextLink(response.getHeaders());
        if (next != null && !isOrgLink(credentials.orgHost(), next)) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, operation + " returned a paging link outside the Okta org");
        }
        backOffWhenLow(response.getHeaders());
        return new OktaPage(items, next);
    }

    static String nextLink(HttpHeaders headers) {
        List<String> values = headers.get(HttpHeaders.LINK);
        if (values == null) return null;
        for (String value : values) {
            Matcher matcher = NEXT_LINK.matcher(value);
            if (matcher.find()) return matcher.group(1);
        }
        return null;
    }

    // ----- rate limits ----------------------------------------------------------------------------------------

    /** After a success, waits for the window to reset when under 10% of it remains, never longer than the policy's maximum backoff. */
    private void backOffWhenLow(HttpHeaders headers) {
        long delay = lowRemainingDelayMs(headers, nowMs.getAsLong(), policies.forProvider(PROVIDER_KEY, null, null, null).maxBackoffMs());
        if (delay <= 0L) return;
        DirectoryThrottleTally.record(delay);
        try {
            sleeper.sleep(delay);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new DirectoryClientException(DirectoryClientException.UNAVAILABLE, null, "Okta read interrupted");
        }
    }

    /** The wait until {@code X-Rate-Limit-Reset} when {@code X-Rate-Limit-Remaining} is under 10% of {@code X-Rate-Limit-Limit}; else 0. */
    static long lowRemainingDelayMs(HttpHeaders headers, long nowMs, long maxBackoffMs) {
        Long limit = number(headers.getFirst("X-Rate-Limit-Limit"));
        Long remaining = number(headers.getFirst("X-Rate-Limit-Remaining"));
        Long reset = number(headers.getFirst("X-Rate-Limit-Reset"));
        if (limit == null || remaining == null || reset == null || limit <= 0 || remaining >= limit * LOW_REMAINING_SHARE) return 0L;
        return Math.min(Math.max(0L, reset * 1000L - nowMs), maxBackoffMs);
    }

    /** The wait for a 429, from {@code X-Rate-Limit-Reset} (epoch seconds), capped by the policy's maximum backoff; null when absent. */
    static Long resetDelayMs(HttpHeaders headers, long nowMs, long maxBackoffMs) {
        Long reset = number(headers.getFirst("X-Rate-Limit-Reset"));
        if (reset == null) return null;
        return Math.min(Math.max(0L, reset * 1000L - nowMs), maxBackoffMs);
    }

    /** The wait until {@code X-Rate-Limit-Reset}, not capped; null when the header is absent or not a number. */
    static Long rawResetDelayMs(HttpHeaders headers, long nowMs) {
        Long reset = number(headers.getFirst("X-Rate-Limit-Reset"));
        return reset == null ? null : Math.max(0L, reset * 1000L - nowMs);
    }

    private static Long number(String value) {
        if (value == null) return null;
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException notANumber) {
            return null;
        }
    }

    // ----- HTTP -----------------------------------------------------------------------------------------------

    private ResponseEntity<String> send(Credentials credentials, String url, HttpMethod method, HttpEntity<?> entity, String operation) {
        OutboundPolicy policy = policies.forProvider(PROVIDER_KEY, null, null, null);
        String orgHost = credentials.orgHost();
        ResponseEntity<String> response;
        try {
            response = http.exchange(url, method, entity, String.class, operation, policy,
                    context -> classify(context, operation, nowMs.getAsLong()), uri -> hostPolicy.validateOkta(uri, orgHost));
        } finally {
            hostPolicy.clearOktaApprovals();
        }
        if (!response.getStatusCode().is2xxSuccessful()) {
            // Redirects are not followed: a 3xx is a failed read, never a hop to another host.
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, response.getStatusCode().value(),
                    operation + " returned an unexpected HTTP " + response.getStatusCode().value());
        }
        if (response.getBody() == null || response.getBody().isBlank()) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, response.getStatusCode().value(), operation + " returned an empty response");
        }
        return response;
    }

    static OutboundFailureDecision<DirectoryClientException> classify(OutboundFailureContext context, String operation, long nowMs) {
        Integer status = context.statusCodeValue();
        String id = context.responseHeaders().getFirst("x-okta-request-id");
        String suffix = id != null && id.matches("[0-9A-Za-z_-]{1,64}") ? " (request-id " + id + ")" : "";
        if (context.error() instanceof IllegalArgumentException) {
            return OutboundFailureDecision.fail(new DirectoryClientException(DirectoryClientException.HOST_REJECTED, null,
                    operation + " was blocked by the outbound host policy"));
        }
        if (status != null && status == 401) {
            return OutboundFailureDecision.fail(new DirectoryClientException(DirectoryClientException.UNAUTHORIZED, 401,
                    operation + " was rejected: check the org URL and the client credentials or API token" + suffix));
        }
        if (status != null && status == 403) {
            return OutboundFailureDecision.fail(new DirectoryClientException(DirectoryClientException.FORBIDDEN, 403,
                    operation + " was denied: the app needs the okta.users.read and okta.groups.read scopes, or the API token's user a read-only administrator role" + suffix));
        }
        long max = context.policy().maxBackoffMs();
        if (status != null && status == 429) {
            Long reset = resetDelayMs(context.responseHeaders(), nowMs, max);
            Long delay = reset != null ? reset : (context.retryAfterDelayMs() == null ? null : Math.min(context.retryAfterDelayMs(), max));
            DirectoryThrottleTally.record(delay);
            DirectoryClientException limited = new DirectoryClientException(DirectoryClientException.RATE_LIMITED, 429,
                    operation + " hit the Okta rate limit (HTTP 429)" + suffix);
            // A reset (or Retry-After) beyond the back-off cap is not waited out: fail like Entra and let the next run retry.
            Long wanted = rawResetDelayMs(context.responseHeaders(), nowMs);
            if (wanted == null) wanted = context.retryAfterDelayMs();
            return wanted != null && wanted > max ? OutboundFailureDecision.fail(limited) : OutboundFailureDecision.retry(delay, limited);
        }
        if (status != null && status >= 400 && status < 500 && status != 408) {
            return OutboundFailureDecision.fail(new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, status,
                    operation + " failed (HTTP " + status + ")" + suffix));
        }
        Long retryAfter = context.retryAfterDelayMs() == null ? null : Math.min(context.retryAfterDelayMs(), max);
        return new OutboundFailureDecision<>(context.isRetryableByDefault(), retryAfter, new DirectoryClientException(
                DirectoryClientException.UNAVAILABLE, status, operation + " failed" + (status == null ? " (network error)" : " (HTTP " + status + ")") + suffix));
    }

    // ----- private-key JWT ------------------------------------------------------------------------------------

    private String assertion(Credentials credentials, String tokenUrl) {
        PrivateKey key = privateKey(credentials.privateKeyPem());
        try {
            JWSSigner signer;
            JWSAlgorithm algorithm;
            if (key instanceof RSAPrivateKey) {
                signer = new RSASSASigner(key);
                algorithm = JWSAlgorithm.RS256;
            } else if (key instanceof ECPrivateKey ec) {
                signer = new ECDSASigner(ec);
                algorithm = com.nimbusds.jose.crypto.impl.ECDSA.resolveAlgorithm(Curve.forECParameterSpec(ec.getParams()));
            } else {
                throw new DirectoryClientException(DirectoryClientException.UNAUTHORIZED, null, "The stored private key type is not supported");
            }
            long now = nowMs.getAsLong();
            JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(credentials.clientId()).subject(credentials.clientId()).audience(tokenUrl)
                    .issueTime(new Date(now)).expirationTime(new Date(now + 5 * 60_000L)).jwtID(UUID.randomUUID().toString()).build();
            SignedJWT jwt = new SignedJWT(new JWSHeader(algorithm), claims);
            jwt.sign(signer);
            return jwt.serialize();
        } catch (JOSEException | RuntimeException failure) {
            if (failure instanceof DirectoryClientException known) throw known;
            throw new DirectoryClientException(DirectoryClientException.UNAUTHORIZED, null, "The stored private key could not be used to sign");
        }
    }

    /** A PKCS#8 ({@code PRIVATE KEY}) or PKCS#1 ({@code RSA PRIVATE KEY}) PEM; whitespace, including none at all, is ignored. */
    static PrivateKey privateKey(String pem) {
        if (pem == null) throw new DirectoryClientException(DirectoryClientException.UNAUTHORIZED, null, "The Okta source has no private key or API token");
        try {
            boolean pkcs1 = pem.contains("-----BEGIN RSA PRIVATE KEY-----");
            if (pem.contains("-----BEGIN EC PRIVATE KEY-----")) {
                throw new DirectoryClientException(DirectoryClientException.UNAUTHORIZED, null,
                        "The stored EC key is in SEC1 form; save it as PKCS#8 (BEGIN PRIVATE KEY)");
            }
            String body = pem.replaceAll("-----(BEGIN|END)[A-Z ]*-----", "").replaceAll("\\s", "");
            byte[] der = Base64.getDecoder().decode(body);
            if (pkcs1) der = wrapPkcs1(der);
            for (String algorithm : List.of("RSA", "EC")) {
                try {
                    return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
                } catch (GeneralSecurityException notThisAlgorithm) {
                    // try the next
                }
            }
        } catch (IllegalArgumentException notBase64) {
            // fall through
        }
        throw new DirectoryClientException(DirectoryClientException.UNAUTHORIZED, null, "The stored private key could not be read");
    }

    /** PKCS#1 RSAPrivateKey into a PKCS#8 PrivateKeyInfo. */
    private static byte[] wrapPkcs1(byte[] pkcs1) {
        byte[] algorithm = {0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
        byte[] version = {0x02, 0x01, 0x00};
        byte[] octets = der(0x04, pkcs1);
        byte[] inner = concat(version, algorithm, octets);
        return der(0x30, inner);
    }

    private static byte[] der(int tag, byte[] content) {
        int length = content.length;
        byte[] header;
        if (length < 0x80) header = new byte[]{(byte) tag, (byte) length};
        else if (length < 0x100) header = new byte[]{(byte) tag, (byte) 0x81, (byte) length};
        else if (length < 0x10000) header = new byte[]{(byte) tag, (byte) 0x82, (byte) (length >> 8), (byte) length};
        else header = new byte[]{(byte) tag, (byte) 0x83, (byte) (length >> 16), (byte) (length >> 8), (byte) length};
        return concat(header, content);
    }

    private static byte[] concat(byte[]... parts) {
        int total = 0;
        for (byte[] part : parts) total += part.length;
        byte[] out = new byte[total];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    /** The instant as ISO-8601 with milliseconds, which Okta's {@code lastUpdated} filters accept. */
    public static String iso(Instant instant) {
        return java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(java.time.ZoneOffset.UTC).format(instant);
    }
}
