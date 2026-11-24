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
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import com.prototype.vulnwatch.client.OktaDirectoryClient.Credentials;
import com.prototype.vulnwatch.client.OktaDirectoryClient.OktaPage;
import com.prototype.vulnwatch.client.http.OutboundFailureContext;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicy;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

class OktaDirectoryClientTest {

    private static final String ORG = "https://acme.okta.com";
    private static final Credentials SSWS = new Credentials(ORG, null, null, "ssws-secret");
    private static final long NOW = 1_800_000_000_000L;

    private MockRestServiceServer server;
    private final List<Long> slept = new ArrayList<>();

    private OktaDirectoryClient client(int maxRetries, long maxBackoffMs) {
        RestTemplate restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).build();
        OutboundHostPolicy policy = OutboundHostPolicy.forTests("test=example.test");
        return new OktaDirectoryClient(new OutboundHttpClient(restTemplate, policy),
                new OutboundPolicyFactory(new OutboundPolicyDefaults(0, maxRetries, 0, maxBackoffMs, true, true)), policy, new ObjectMapper(),
                () -> NOW, slept::add);
    }

    private static final String USERS = ORG + "/api/v1/users?limit=200";

    @Test
    void followsLinkHeaderOnSameHostOnly() {
        OktaDirectoryClient client = client(3, 60_000);
        String second = ORG + "/api/v1/users?after=abc&limit=200";
        server.expect(once(), requestTo(USERS)).andExpect(method(HttpMethod.GET)).andExpect(header("Authorization", "SSWS ssws-secret"))
                .andRespond(withSuccess("[{\"id\":\"u1\"}]", MediaType.APPLICATION_JSON)
                        .headers(link("<" + second + ">; rel=\"next\"", "<" + USERS + ">; rel=\"self\"")));
        server.expect(once(), requestTo(second)).andRespond(withSuccess("[{\"id\":\"u2\"}]", MediaType.APPLICATION_JSON)
                .headers(link("<" + second + ">; rel=\"self\"")));
        OktaPage first = client.page(SSWS, "SSWS ssws-secret", USERS, "users");
        assertEquals(second, first.next());
        OktaPage last = client.page(SSWS, "SSWS ssws-secret", first.next(), "users");
        assertNull(last.next());
        server.verify();
    }

    @Test
    void aNextLinkOnAnotherHostFailsTheReadWithoutFollowingIt() {
        for (String foreign : List.of("https://evil.example/api/v1/users?after=1", "https://evil-okta.com/api/v1/users", "https://okta.com.evil.test/x",
                "https://other.okta.com/api/v1/users?after=1", "http://acme.okta.com/api/v1/users?after=1", "https://93.184.216.34/api/v1/users")) {
            OktaDirectoryClient client = client(3, 60_000);
            server.expect(once(), requestTo(USERS)).andRespond(withSuccess("[]", MediaType.APPLICATION_JSON).headers(link("<" + foreign + ">; rel=\"next\"")));
            DirectoryClientException failure = assertThrows(DirectoryClientException.class, () -> client.page(SSWS, "SSWS ssws-secret", USERS, "users"));
            assertEquals("BAD_RESPONSE", failure.code(), foreign);
            server.verify();
            assertThrows(DirectoryClientException.class, () -> client.page(SSWS, "SSWS ssws-secret", foreign, "users"), foreign);
        }
    }

    @Test
    void usersStartUrlSearchesFromTheWatermarkAndAFullListOmitsSearch() {
        assertEquals(ORG + "/api/v1/users?limit=200", OktaDirectoryClient.usersStartUrl(ORG, null));
        String url = OktaDirectoryClient.usersStartUrl(ORG, "2026-11-01T00:00:00.000Z");
        assertEquals("lastUpdated gt \"2026-11-01T00:00:00.000Z\"", URLDecoder.decode(URI.create(url).getRawQuery().split("search=")[1], StandardCharsets.UTF_8));
        assertEquals(ORG + "/api/v1/groups/00g1/users?limit=200", OktaDirectoryClient.groupMembersStartUrl(ORG, "00g1"));
        assertThrows(IllegalArgumentException.class, () -> OktaDirectoryClient.groupMembersStartUrl(ORG, "../x"));
    }

    @Test
    void rateLimitResetHonored() {
        // 429 carries the reset as epoch seconds; the delay is that moment minus now, capped by the policy's maximum backoff.
        OutboundPolicy policy = new OutboundPolicyFactory(new OutboundPolicyDefaults(0, 3, 0, 60_000, true, true)).forProvider("okta", null, null, null);
        var thirtySeconds = OktaDirectoryClient.classify(context(HttpStatus.TOO_MANY_REQUESTS, policy, "X-Rate-Limit-Reset", String.valueOf(NOW / 1000 + 30)), "users", NOW);
        assertTrue(thirtySeconds.retryable());
        assertEquals(30_000L, thirtySeconds.retryDelayMs());
        assertEquals("RATE_LIMITED", thirtySeconds.terminalException().code());
        var capped = OktaDirectoryClient.classify(context(HttpStatus.TOO_MANY_REQUESTS, policy, "X-Rate-Limit-Reset", String.valueOf(NOW / 1000 + 3600)), "users", NOW);
        // A reset beyond the maximum backoff is not retried (STRIDE finding 5): the run fails and the next schedule tries again.
        assertFalse(capped.retryable());
        assertEquals("RATE_LIMITED", capped.terminalException().code());
        var atTheCap = OktaDirectoryClient.classify(context(HttpStatus.TOO_MANY_REQUESTS, policy, "X-Rate-Limit-Reset", String.valueOf(NOW / 1000 + 60)), "users", NOW);
        assertTrue(atTheCap.retryable());
        assertEquals(60_000L, atTheCap.retryDelayMs());
        var past = OktaDirectoryClient.classify(context(HttpStatus.TOO_MANY_REQUESTS, policy, "X-Rate-Limit-Reset", String.valueOf(NOW / 1000 - 5)), "users", NOW);
        assertEquals(0L, past.retryDelayMs());
        var none = OktaDirectoryClient.classify(context(HttpStatus.TOO_MANY_REQUESTS, policy, "X-Other", "1"), "users", NOW);
        assertTrue(none.retryable());
        assertNull(none.retryDelayMs());

        // End to end: the first call is limited and succeeds on the retry.
        OktaDirectoryClient client = client(3, 60_000);
        server.expect(once(), requestTo(USERS)).andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS).header("X-Rate-Limit-Reset", String.valueOf(NOW / 1000 - 1)));
        server.expect(once(), requestTo(USERS)).andRespond(withSuccess("[]", MediaType.APPLICATION_JSON));
        assertEquals(0, client.page(SSWS, "SSWS ssws-secret", USERS, "users").items().size());
        server.verify();
    }

    @Test
    void persistentLimitingEndsInRateLimitedAfterBoundedRetries() {
        OktaDirectoryClient client = client(2, 60_000);
        server.expect(org.springframework.test.web.client.ExpectedCount.times(2), requestTo(USERS))
                .andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS).header("X-Rate-Limit-Reset", String.valueOf(NOW / 1000 - 1)));
        assertEquals("RATE_LIMITED", assertThrows(DirectoryClientException.class, () -> client.page(SSWS, "SSWS ssws-secret", USERS, "users")).code());
        server.verify();
    }

    @Test
    void lowRemainingBacksOffUntilTheWindowResets() {
        OktaDirectoryClient client = client(3, 60_000);
        HttpHeaders low = new HttpHeaders();
        low.add("X-Rate-Limit-Limit", "100");
        low.add("X-Rate-Limit-Remaining", "9");
        low.add("X-Rate-Limit-Reset", String.valueOf(NOW / 1000 + 12));
        server.expect(once(), requestTo(USERS)).andRespond(withSuccess("[]", MediaType.APPLICATION_JSON).headers(low));
        client.page(SSWS, "SSWS ssws-secret", USERS, "users");
        assertEquals(List.of(12_000L), slept);

        // Exactly 10% remaining, plenty remaining, or missing headers: no wait.
        for (String remaining : List.of("10", "50")) {
            HttpHeaders ok = new HttpHeaders();
            ok.add("X-Rate-Limit-Limit", "100");
            ok.add("X-Rate-Limit-Remaining", remaining);
            ok.add("X-Rate-Limit-Reset", String.valueOf(NOW / 1000 + 12));
            assertEquals(0L, OktaDirectoryClient.lowRemainingDelayMs(ok, NOW, 60_000));
        }
        assertEquals(0L, OktaDirectoryClient.lowRemainingDelayMs(new HttpHeaders(), NOW, 60_000));
        assertEquals(60_000L, OktaDirectoryClient.lowRemainingDelayMs(low, NOW - 3_600_000, 60_000), "capped by the policy maximum");
    }

    @Test
    void statusesMapToStableCodesWithRequestIdsOnly() {
        for (var expected : List.of(
                new Object[]{HttpStatus.UNAUTHORIZED, "UNAUTHORIZED"}, new Object[]{HttpStatus.FORBIDDEN, "FORBIDDEN"},
                new Object[]{HttpStatus.BAD_REQUEST, "BAD_RESPONSE"}, new Object[]{HttpStatus.NOT_FOUND, "BAD_RESPONSE"})) {
            OktaDirectoryClient client = client(3, 60_000);
            server.expect(once(), requestTo(USERS)).andRespond(withStatus((HttpStatus) expected[0]).header("x-okta-request-id", "req1")
                    .contentType(MediaType.APPLICATION_JSON).body("{\"errorSummary\":\"user detail ada@example.test\"}"));
            DirectoryClientException failure = assertThrows(DirectoryClientException.class, () -> client.page(SSWS, "SSWS ssws-secret", USERS, "users"));
            assertEquals(expected[1], failure.code());
            assertTrue(failure.getMessage().contains("req1"));
            assertFalse(failure.getMessage().contains("ada@example.test"));
            assertFalse(failure.getMessage().contains("ssws-secret"));
        }
        OktaDirectoryClient client = client(2, 60_000);
        server.expect(org.springframework.test.web.client.ExpectedCount.times(2), requestTo(USERS)).andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE));
        assertEquals("UNAVAILABLE", assertThrows(DirectoryClientException.class, () -> client.page(SSWS, "SSWS ssws-secret", USERS, "users")).code());
    }

    @Test
    void redirectNotFollowed() {
        OktaDirectoryClient client = client(3, 60_000);
        server.expect(once(), requestTo(USERS)).andRespond(withStatus(HttpStatus.FOUND).header("Location", "https://evil.example/steal"));
        DirectoryClientException failure = assertThrows(DirectoryClientException.class, () -> client.page(SSWS, "SSWS ssws-secret", USERS, "users"));
        assertEquals("BAD_RESPONSE", failure.code());
        assertTrue(failure.getMessage().contains("302"));
        server.verify();
    }

    @Test
    void anApiTokenNeedsNoTokenCall() {
        assertEquals("SSWS ssws-secret", client(3, 60_000).authorization(SSWS));
        assertFalse(SSWS.toString().contains("ssws-secret"));
    }

    @Test
    void privateKeyAuthSignsAClientAssertionAndExchangesItAtTheOrgTokenEndpoint() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        String body = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
        // The key is pasted on one line, as the password field delivers it.
        String pem = "-----BEGIN PRIVATE KEY----- " + body + " -----END PRIVATE KEY-----";
        Credentials credentials = new Credentials(ORG, "0oa1", pem, null);
        OktaDirectoryClient client = client(3, 60_000);
        var captured = new String[1];
        server.expect(once(), requestTo(ORG + "/oauth2/v1/token")).andExpect(method(HttpMethod.POST))
                .andExpect(content().string(org.hamcrest.Matchers.allOf(
                        org.hamcrest.Matchers.containsString("grant_type=client_credentials"),
                        org.hamcrest.Matchers.containsString("scope=okta.users.read+okta.groups.read"),
                        org.hamcrest.Matchers.containsString("client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"))))
                .andExpect(request -> captured[0] = request.getBody().toString())
                .andRespond(withSuccess("{\"access_token\":\"at-1\",\"token_type\":\"Bearer\"}", MediaType.APPLICATION_JSON));

        assertEquals("Bearer at-1", client.authorization(credentials));
        server.verify();

        String assertion = URLDecoder.decode(captured[0].split("client_assertion=")[1].split("&")[0], StandardCharsets.UTF_8);
        SignedJWT jwt = SignedJWT.parse(assertion);
        assertTrue(jwt.verify(new RSASSAVerifier((RSAPublicKey) pair.getPublic())));
        assertEquals("0oa1", jwt.getJWTClaimsSet().getIssuer());
        assertEquals("0oa1", jwt.getJWTClaimsSet().getSubject());
        assertEquals(List.of(ORG + "/oauth2/v1/token"), jwt.getJWTClaimsSet().getAudience());
        assertEquals(NOW + 300_000L, jwt.getJWTClaimsSet().getExpirationTime().getTime());
        assertNotBlank(jwt.getJWTClaimsSet().getJWTID());
        assertFalse(credentials.toString().contains(body));
    }

    @Test
    void pkcs1RsaKeysAreAcceptedAndOtherKeysAreRefusedCleanly() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        byte[] pkcs8 = generator.generateKeyPair().getPrivate().getEncoded();
        // PKCS#8 -> PKCS#1: drop the 26-byte PrivateKeyInfo prefix of a 2048-bit key (ASN.1: 4-byte header, version, algorithm, 4-byte octet header).
        byte[] pkcs1 = java.util.Arrays.copyOfRange(pkcs8, 26, pkcs8.length);
        String pem = "-----BEGIN RSA PRIVATE KEY-----\n" + Base64.getMimeEncoder().encodeToString(pkcs1) + "\n-----END RSA PRIVATE KEY-----";
        assertEquals("RSA", OktaDirectoryClient.privateKey(pem).getAlgorithm());
        assertEquals("UNAUTHORIZED", assertThrows(DirectoryClientException.class,
                () -> OktaDirectoryClient.privateKey("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----")).code());
        assertEquals("UNAUTHORIZED", assertThrows(DirectoryClientException.class,
                () -> OktaDirectoryClient.privateKey("-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----")).code());
    }

    @Test
    void anElliptic256KeyAlsoSigns() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        String pem = "-----BEGIN PRIVATE KEY-----" + Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded())
                + "-----END PRIVATE KEY-----";
        OktaDirectoryClient client = client(3, 60_000);
        server.expect(once(), requestTo(ORG + "/oauth2/v1/token")).andRespond(withSuccess("{\"access_token\":\"at-2\"}", MediaType.APPLICATION_JSON));
        assertEquals("Bearer at-2", client.authorization(new Credentials(ORG, "0oa1", pem, null)));
    }

    @Test
    void aTokenResponseWithoutATokenIsABadResponseAndNoCredentialIsUnauthorized() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        String pem = "-----BEGIN PRIVATE KEY-----" + Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded())
                + "-----END PRIVATE KEY-----";
        OktaDirectoryClient client = client(3, 60_000);
        server.expect(once(), requestTo(ORG + "/oauth2/v1/token")).andRespond(withSuccess("{}", MediaType.APPLICATION_JSON));
        assertEquals("BAD_RESPONSE", assertThrows(DirectoryClientException.class,
                () -> client.authorization(new Credentials(ORG, "0oa1", pem, null))).code());
        assertEquals("UNAUTHORIZED", assertThrows(DirectoryClientException.class,
                () -> client.authorization(new Credentials(ORG, "0oa1", null, null))).code());
    }

    private static void assertNotBlank(String value) {
        assertTrue(value != null && !value.isBlank());
    }

    private static HttpHeaders link(String... values) {
        HttpHeaders headers = new HttpHeaders();
        for (String value : values) headers.add(HttpHeaders.LINK, value);
        return headers;
    }

    private static OutboundFailureContext context(HttpStatus status, OutboundPolicy policy, String header, String value) {
        HttpHeaders headers = new HttpHeaders();
        headers.add(header, value);
        return new OutboundFailureContext(USERS, "users", policy,
                HttpClientErrorException.create(status, status.name(), headers, new byte[0], StandardCharsets.UTF_8), 1, 3);
    }
}
