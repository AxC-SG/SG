package com.prototype.vulnwatch.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OutboundFailureContext;
import com.prototype.vulnwatch.client.http.OutboundFailureDecision;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicy;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;

/**
 * Microsoft Graph delta reads of users, groups and group members for the Entra directory sync. Every call goes through
 * {@link OutboundHttpClient} under the {@value #PROVIDER_KEY} provider policy (only {@code graph.microsoft.com} and
 * {@code login.microsoftonline.com}); redirects are never followed, and every {@code @odata.nextLink} and
 * {@code @odata.deltaLink} is revalidated against {@code graph.microsoft.com} before it is used. The client keeps no
 * state. Response bodies and the client secret are never logged or placed in an exception message.
 *
 * <p>Required application permissions (admin consent): {@code User.Read.All} and {@code GroupMember.Read.All}.
 */
@Component
public class EntraDirectoryClient {

    public static final String PROVIDER_KEY = "entra-directory";
    public static final String GRAPH_HOST = "graph.microsoft.com";
    static final String GRAPH = "https://graph.microsoft.com";
    static final String LOGIN = "https://login.microsoftonline.com/";
    static final String USER_SELECT = "id,userPrincipalName,mail,displayName,givenName,surname,accountEnabled,employeeId,department";
    public static final int MAX_GROUPS_PER_FILTER = 50;
    private static final String PAGE_SIZE = "odata.maxpagesize=200";

    private final OutboundHttpClient http;
    private final OutboundPolicyFactory policies;
    private final ObjectMapper objectMapper;

    public EntraDirectoryClient(OutboundHttpClient http, OutboundPolicyFactory policies, ObjectMapper objectMapper) {
        this.http = http;
        this.policies = policies;
        this.objectMapper = objectMapper;
    }

    /** The app registration's credentials. The secret never appears in {@link #toString()}. */
    public record Credentials(String directoryTenantId, String clientId, String clientSecret) {
        @Override
        public String toString() {
            return "Credentials[redacted]";
        }
    }

    /** One response page: its items, and either the next page's link or, on the last page, the delta link. */
    public record GraphPage(List<JsonNode> values, String nextLink, String deltaLink) { }

    // ----- start URLs and link validation ---------------------------------------------------------------------

    public static String usersStartUrl() {
        return GRAPH + "/v1.0/users/delta?$select=" + USER_SELECT;
    }

    /** The groups delta start URL, restricted to {@code groupIds} (at most {@value #MAX_GROUPS_PER_FILTER}) when not empty. */
    public static String groupsStartUrl(List<String> groupIds) {
        if (groupIds.size() > MAX_GROUPS_PER_FILTER) {
            throw new IllegalArgumentException("At most " + MAX_GROUPS_PER_FILTER + " groups per request");
        }
        String url = GRAPH + "/v1.0/groups/delta?$select=id,displayName,members";
        if (groupIds.isEmpty()) return url;
        List<String> quoted = new ArrayList<>();
        for (String id : groupIds) quoted.add("'" + id + "'");
        return url + "&$filter=id%20in%20(" + String.join(",", quoted) + ")";
    }

    /** Whether {@code link} is an https link on exactly {@code graph.microsoft.com}, with no user info and no unusual port. */
    public static boolean isGraphLink(String link) {
        if (link == null) return false;
        try {
            URI uri = URI.create(link);
            return "https".equalsIgnoreCase(uri.getScheme()) && uri.getRawUserInfo() == null && GRAPH_HOST.equals(
                    uri.getHost() == null ? null : uri.getHost().toLowerCase(Locale.ROOT)) && (uri.getPort() == -1 || uri.getPort() == 443);
        } catch (IllegalArgumentException malformed) {
            return false;
        }
    }

    // ----- calls ----------------------------------------------------------------------------------------------

    /** An app-only Graph token (client-credentials flow). */
    public String token(Credentials credentials) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("client_id", credentials.clientId());
        form.add("client_secret", credentials.clientSecret());
        form.add("scope", GRAPH + "/.default");
        form.add("grant_type", "client_credentials");
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        headers.setAccept(List.of(MediaType.APPLICATION_JSON));
        JsonNode body = send(LOGIN + credentials.directoryTenantId() + "/oauth2/v2.0/token", HttpMethod.POST,
                new HttpEntity<>(form, headers), "Entra ID sign-in");
        String token = body.path("access_token").asText(null);
        if (token == null || token.isBlank()) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, "Entra ID returned no access token");
        }
        return token;
    }

    /** Reads one page. {@code url} must be a Graph link; a nextLink or deltaLink on any other host fails the read. */
    public GraphPage page(String token, String url, String operation) {
        if (!isGraphLink(url)) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, operation + " used a link outside Microsoft Graph");
        }
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        headers.setAccept(List.of(MediaType.APPLICATION_JSON));
        headers.add("Prefer", PAGE_SIZE);
        JsonNode body = send(url, HttpMethod.GET, new HttpEntity<Void>(headers), operation);
        JsonNode value = body.path("value");
        if (!value.isArray()) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, operation + " returned no value array");
        }
        List<JsonNode> items = new ArrayList<>(value.size());
        value.forEach(items::add);
        String next = text(body, "@odata.nextLink");
        String delta = text(body, "@odata.deltaLink");
        if ((next != null && !isGraphLink(next)) || (delta != null && !isGraphLink(delta))) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, operation + " returned a paging link outside Microsoft Graph");
        }
        if (next == null && delta == null) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, operation + " returned neither a next link nor a delta link");
        }
        return new GraphPage(items, next, delta);
    }

    private static String text(JsonNode body, String field) {
        String value = body.path(field).asText(null);
        return value == null || value.isBlank() ? null : value;
    }

    private JsonNode send(String url, HttpMethod method, HttpEntity<?> entity, String operation) {
        OutboundPolicy policy = policies.forProvider(PROVIDER_KEY, null, null, null);
        ResponseEntity<String> response = http.exchange(url, method, entity, String.class, operation, policy,
                context -> classify(context, operation));
        if (!response.getStatusCode().is2xxSuccessful()) {
            // Redirects are not followed: a 3xx is a failed read, never a hop to another host.
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, response.getStatusCode().value(),
                    operation + " returned an unexpected HTTP " + response.getStatusCode().value());
        }
        String body = response.getBody();
        if (body == null || body.isBlank()) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, response.getStatusCode().value(), operation + " returned an empty response");
        }
        try {
            return objectMapper.readTree(body);
        } catch (Exception malformed) {
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, response.getStatusCode().value(), operation + " returned malformed JSON");
        }
    }

    static OutboundFailureDecision<DirectoryClientException> classify(OutboundFailureContext context, String operation) {
        Integer status = context.statusCodeValue();
        String requestId = requestId(context);
        String suffix = requestId == null ? "" : " (request-id " + requestId + ")";
        if (context.error() instanceof IllegalArgumentException) {
            return OutboundFailureDecision.fail(new DirectoryClientException(DirectoryClientException.HOST_REJECTED, null,
                    operation + " was blocked by the outbound host policy"));
        }
        if (status != null && status == 401) {
            return OutboundFailureDecision.fail(new DirectoryClientException(DirectoryClientException.UNAUTHORIZED, 401,
                    operation + " was rejected: check the directory ID, application ID and client secret" + suffix));
        }
        if (status != null && status == 403) {
            return OutboundFailureDecision.fail(new DirectoryClientException(DirectoryClientException.FORBIDDEN, 403,
                    operation + " was denied: grant admin consent for the User.Read.All and GroupMember.Read.All application permissions" + suffix));
        }
        if (status != null && (status == 410 || (status == 400 && resyncCode(context)))) {
            return OutboundFailureDecision.fail(DirectoryClientException.reset(status, operation + " says the delta state expired (HTTP " + status + ")" + suffix));
        }
        Long retryAfter = capped(context.retryAfterDelayMs(), context.policy());
        if (status != null && (status == 429 || status == 503)) {
            DirectoryClientException limited = new DirectoryClientException(
                    status == 429 ? DirectoryClientException.RATE_LIMITED : DirectoryClientException.UNAVAILABLE, status,
                    operation + " is throttled (HTTP " + status + ")" + suffix);
            DirectoryThrottleTally.record(retryAfter);
            boolean tooLong = context.retryAfterDelayMs() != null && context.retryAfterDelayMs() > context.policy().maxBackoffMs();
            return tooLong ? OutboundFailureDecision.fail(limited) : OutboundFailureDecision.retry(retryAfter, limited);
        }
        DirectoryClientException unavailable = new DirectoryClientException(DirectoryClientException.UNAVAILABLE, status,
                operation + " failed" + (status == null ? " (network error)" : " (HTTP " + status + ")") + suffix);
        return new OutboundFailureDecision<>(context.isRetryableByDefault(), retryAfter, unavailable);
    }

    private static Long capped(Long delayMs, OutboundPolicy policy) {
        return delayMs == null ? null : Math.min(delayMs, policy.maxBackoffMs());
    }

    /** {@code syncStateNotFound} and {@code resyncRequired} in Graph's error body. The body itself is never kept or logged. */
    private static boolean resyncCode(OutboundFailureContext context) {
        String body = context.responseBody();
        return body != null && (body.contains("syncStateNotFound") || body.contains("resyncRequired"));
    }

    private static String requestId(OutboundFailureContext context) {
        String id = context.responseHeaders().getFirst("request-id");
        return id != null && id.matches("[0-9A-Za-z-]{1,64}") ? id : null;
    }
}
