package com.prototype.vulnwatch.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.ExpectedCount.once;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.EntraDirectoryClient.Credentials;
import com.prototype.vulnwatch.client.EntraDirectoryClient.GraphPage;
import com.prototype.vulnwatch.client.http.OutboundFailureContext;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicy;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

class EntraDirectoryClientTest {

    private static final String GRAPH = "https://graph.microsoft.com/v1.0/";
    private static final String TENANT = "11111111-2222-3333-4444-555555555555";
    private static final Credentials CREDENTIALS = new Credentials(TENANT, "app-id", "s3cret-value");

    private MockRestServiceServer server;

    private EntraDirectoryClient client(int maxRetries) {
        RestTemplate restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).build();
        return new EntraDirectoryClient(new OutboundHttpClient(restTemplate, OutboundHostPolicy.forTests()),
                new OutboundPolicyFactory(new OutboundPolicyDefaults(0, maxRetries, 0, 500, true, true)), new ObjectMapper());
    }

    @Test
    void pagesUntilDeltaLink() {
        EntraDirectoryClient client = client(3);
        String second = GRAPH + "users/delta?$skiptoken=abc";
        String delta = GRAPH + "users/delta?$deltatoken=xyz";
        server.expect(once(), requestTo(EntraDirectoryClient.usersStartUrl())).andExpect(method(HttpMethod.GET))
                .andExpect(header("Authorization", "Bearer tok")).andExpect(header("Prefer", "odata.maxpagesize=200"))
                .andRespond(withSuccess("{\"value\":[{\"id\":\"u1\"}],\"@odata.nextLink\":\"" + second + "\"}", MediaType.APPLICATION_JSON));
        server.expect(once(), requestTo(second))
                .andRespond(withSuccess("{\"value\":[{\"id\":\"u2\"}],\"@odata.deltaLink\":\"" + delta + "\"}", MediaType.APPLICATION_JSON));

        GraphPage first = client.page("tok", EntraDirectoryClient.usersStartUrl(), "users");
        assertEquals(second, first.nextLink());
        assertNull(first.deltaLink());
        GraphPage last = client.page("tok", first.nextLink(), "users");
        assertNull(last.nextLink());
        assertEquals(delta, last.deltaLink());
        assertEquals(1, last.values().size());
        server.verify();
    }

    @Test
    void groupsFilterIsLimitedToFiftyIdsPerRequest() {
        List<String> ids = java.util.stream.IntStream.range(0, 51).mapToObj(i -> "g" + i).toList();
        assertThrows(IllegalArgumentException.class, () -> EntraDirectoryClient.groupsStartUrl(ids));
        assertTrue(EntraDirectoryClient.groupsStartUrl(ids.subList(0, 50)).contains("$filter=id%20in%20('g0',"));
        assertTrue(EntraDirectoryClient.groupsStartUrl(List.of()).endsWith("$select=id,displayName,members"));
    }

    @Test
    void rejectsNextLinkOnForeignHost() {
        EntraDirectoryClient client = client(3);
        server.expect(once(), requestTo(EntraDirectoryClient.usersStartUrl()))
                .andRespond(withSuccess("{\"value\":[],\"@odata.nextLink\":\"https://evil.example/v1.0/users/delta?$skiptoken=1\"}", MediaType.APPLICATION_JSON));
        DirectoryClientException failure = assertThrows(DirectoryClientException.class,
                () -> client.page("tok", EntraDirectoryClient.usersStartUrl(), "users"));
        assertEquals("BAD_RESPONSE", failure.code());
        server.verify();

        // The link is checked before it is followed, whatever its shape.
        for (String link : List.of("http://graph.microsoft.com/v1.0/users/delta", "https://graph.microsoft.com.evil.test/v1.0/x",
                "https://evil.graph.microsoft.com/v1.0/x", "https://user@graph.microsoft.com/v1.0/x", "https://graph.microsoft.com:8443/v1.0/x", "not a url")) {
            assertFalse(EntraDirectoryClient.isGraphLink(link), link);
            assertThrows(DirectoryClientException.class, () -> client.page("tok", link, "users"));
        }
        assertTrue(EntraDirectoryClient.isGraphLink("https://graph.microsoft.com/v1.0/users/delta?$skiptoken=1"));
    }

    @Test
    void deltaLinkOnForeignHostFailsToo() {
        EntraDirectoryClient client = client(3);
        server.expect(once(), requestTo(EntraDirectoryClient.usersStartUrl()))
                .andRespond(withSuccess("{\"value\":[],\"@odata.deltaLink\":\"https://evil.example/d\"}", MediaType.APPLICATION_JSON));
        assertEquals("BAD_RESPONSE", assertThrows(DirectoryClientException.class,
                () -> client.page("tok", EntraDirectoryClient.usersStartUrl(), "users")).code());
    }

    @Test
    void retryAfterHonored() {
        EntraDirectoryClient client = client(3);
        server.expect(once(), requestTo(EntraDirectoryClient.usersStartUrl()))
                .andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS).header("Retry-After", "0"));
        server.expect(once(), requestTo(EntraDirectoryClient.usersStartUrl()))
                .andRespond(withSuccess("{\"value\":[],\"@odata.deltaLink\":\"" + GRAPH + "users/delta?$deltatoken=1\"}", MediaType.APPLICATION_JSON));
        assertEquals(0, client.page("tok", EntraDirectoryClient.usersStartUrl(), "users").values().size());
        server.verify();

        // The delay is the header's value, and a header longer than the policy allows ends the read instead of waiting.
        OutboundPolicy policy = new OutboundPolicyFactory(new OutboundPolicyDefaults(0, 3, 0, 60_000, true, true))
                .forProvider(EntraDirectoryClient.PROVIDER_KEY, null, null, null);
        var wait = EntraDirectoryClient.classify(context(HttpStatus.SERVICE_UNAVAILABLE, "7", policy), "users");
        assertTrue(wait.retryable());
        assertEquals(7_000L, wait.retryDelayMs());
        var tooLong = EntraDirectoryClient.classify(context(HttpStatus.TOO_MANY_REQUESTS, "3600", policy), "users");
        assertFalse(tooLong.retryable());
        assertEquals("RATE_LIMITED", tooLong.terminalException().code());
    }

    @Test
    void throttlingStopsAfterTheBoundedRetries() {
        EntraDirectoryClient client = client(2);
        server.expect(org.springframework.test.web.client.ExpectedCount.times(2), requestTo(EntraDirectoryClient.usersStartUrl()))
                .andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS).header("Retry-After", "0"));
        assertEquals("RATE_LIMITED", assertThrows(DirectoryClientException.class,
                () -> client.page("tok", EntraDirectoryClient.usersStartUrl(), "users")).code());
        server.verify();
    }

    @Test
    void forbiddenNamesMissingPermission() {
        EntraDirectoryClient client = client(3);
        server.expect(once(), requestTo(EntraDirectoryClient.usersStartUrl()))
                .andRespond(withStatus(HttpStatus.FORBIDDEN).header("request-id", "req-123").contentType(MediaType.APPLICATION_JSON)
                        .body("{\"error\":{\"message\":\"secret detail\"}}"));
        DirectoryClientException failure = assertThrows(DirectoryClientException.class,
                () -> client.page("tok", EntraDirectoryClient.usersStartUrl(), "users"));
        assertEquals("FORBIDDEN", failure.code());
        assertTrue(failure.getMessage().contains("User.Read.All"));
        assertTrue(failure.getMessage().contains("GroupMember.Read.All"));
        assertTrue(failure.getMessage().contains("req-123"));
        assertFalse(failure.getMessage().contains("secret detail"));
    }

    @Test
    void goneAndResyncRequiredRequestAReset() {
        assertTrue(usersFailure(withStatus(HttpStatus.GONE)).resetRequired());
        assertTrue(usersFailure(withStatus(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":{\"code\":\"resyncRequired\"}}")).resetRequired());
        assertTrue(usersFailure(withStatus(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":{\"code\":\"syncStateNotFound\"}}")).resetRequired());
        assertFalse(usersFailure(withStatus(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":{\"code\":\"Request_BadRequest\"}}")).resetRequired());
    }

    private DirectoryClientException usersFailure(org.springframework.test.web.client.ResponseCreator response) {
        EntraDirectoryClient fresh = client(3);
        server.expect(once(), requestTo(EntraDirectoryClient.usersStartUrl())).andRespond(response);
        return assertThrows(DirectoryClientException.class, () -> fresh.page("tok", EntraDirectoryClient.usersStartUrl(), "users"));
    }

    @Test
    void redirectNotFollowed() {
        EntraDirectoryClient client = client(3);
        server.expect(once(), requestTo(EntraDirectoryClient.usersStartUrl()))
                .andRespond(withStatus(HttpStatus.FOUND).header("Location", "https://evil.example/steal"));
        DirectoryClientException failure = assertThrows(DirectoryClientException.class,
                () -> client.page("tok", EntraDirectoryClient.usersStartUrl(), "users"));
        assertEquals("BAD_RESPONSE", failure.code());
        assertTrue(failure.getMessage().contains("302"));
        server.verify();
    }

    @Test
    void tokenUsesTheClientCredentialsFlowOnTheTenantsLoginEndpoint() {
        EntraDirectoryClient client = client(3);
        server.expect(once(), requestTo("https://login.microsoftonline.com/" + TENANT + "/oauth2/v2.0/token"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().string(org.hamcrest.Matchers.allOf(
                        org.hamcrest.Matchers.containsString("grant_type=client_credentials"),
                        org.hamcrest.Matchers.containsString("client_id=app-id"),
                        org.hamcrest.Matchers.containsString("scope=https%3A%2F%2Fgraph.microsoft.com%2F.default"))))
                .andRespond(withSuccess("{\"access_token\":\"tok-1\"}", MediaType.APPLICATION_JSON));
        assertEquals("tok-1", client.token(CREDENTIALS));
        assertFalse(CREDENTIALS.toString().contains("s3cret-value"));
    }

    @Test
    void rejectedCredentialsAreUnauthorizedWithoutEchoingTheSecret() {
        EntraDirectoryClient client = client(3);
        server.expect(once(), requestTo("https://login.microsoftonline.com/" + TENANT + "/oauth2/v2.0/token"))
                .andRespond(withStatus(HttpStatus.UNAUTHORIZED).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"error_description\":\"AADSTS7000215 s3cret-value\"}"));
        DirectoryClientException failure = assertThrows(DirectoryClientException.class, () -> client.token(CREDENTIALS));
        assertEquals("UNAUTHORIZED", failure.code());
        assertFalse(failure.getMessage().contains("s3cret-value"));
    }

    @Test
    void aPageWithoutAValueArrayOrLinkIsABadResponse() {
        assertEquals("BAD_RESPONSE", usersFailure(withSuccess("{\"x\":1}", MediaType.APPLICATION_JSON)).code());
        assertEquals("BAD_RESPONSE", usersFailure(withSuccess("{\"value\":[]}", MediaType.APPLICATION_JSON)).code());
        assertEquals("BAD_RESPONSE", usersFailure(withSuccess("not json", MediaType.APPLICATION_JSON)).code());
    }

    private static OutboundFailureContext context(HttpStatus status, String retryAfter, OutboundPolicy policy) {
        HttpHeaders headers = new HttpHeaders();
        headers.add("Retry-After", retryAfter);
        return new OutboundFailureContext("https://graph.microsoft.com/v1.0/users/delta", "users", policy,
                HttpClientErrorException.create(status, status.name(), headers, new byte[0], StandardCharsets.UTF_8), 1, 3);
    }
}
