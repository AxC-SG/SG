package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;

class DepsDevClientTest {
    private final RestTemplate rest=new RestTemplate();
    private final OutboundPolicyFactory policies=new OutboundPolicyFactory(new OutboundPolicyDefaults(0L,3,1L,10L,true,true));
    private MockRestServiceServer server;
    private DepsDevClient client;

    @BeforeEach void setUp() {
        server=MockRestServiceServer.bindTo(rest).build();
        client=new DepsDevClient(new OutboundHttpClient(rest,OutboundHostPolicy.forTests("deps-dev=api.deps.dev")),policies,new ObjectMapper());
    }

    @Test void requestsTheFixedOriginWithAnEncodedNameAndReturnsTheObject() {
        server.expect(requestTo("https://api.deps.dev/v3/systems/NPM/packages/%40scope%2Fname/versions/1.0.0")).andExpect(method(HttpMethod.GET))
                .andExpect(header(HttpHeaders.ACCEPT,MediaType.APPLICATION_JSON_VALUE))
                .andRespond(withSuccess("{\"versionKey\":{\"name\":\"@scope/name\"}}",MediaType.APPLICATION_JSON));
        assertEquals("@scope/name",client.version(new PackageCoordinate("NPM","@scope/name","1.0.0")).path("versionKey").path("name").asText());
        server.verify();
    }

    @Test void aRedirectIsAFailureNotEvidence() {
        server.expect(requestTo("https://api.deps.dev/v3/advisories/GHSA-abcd")).andRespond(withStatus(HttpStatus.FOUND).location(java.net.URI.create("https://evil.test/")));
        assertEquals(302,assertThrows(DepsDevClient.ProviderFailure.class,()->client.advisory("GHSA-abcd")).status);
        server.verify();
    }

    @Test void rateLimitIsReportedOnceWithTheProvidersRetryAfter() {
        server.expect(ExpectedCount.once(),requestTo("https://api.deps.dev/v3/advisories/GHSA-abcd"))
                .andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS).header(HttpHeaders.RETRY_AFTER,"120"));
        var failure=assertThrows(DepsDevClient.ProviderFailure.class,()->client.advisory("GHSA-abcd"));
        assertEquals(429,failure.status);assertEquals(120,failure.retryAfterSeconds);
        server.verify();
    }

    @Test void oversizedAndNonObjectBodiesAreRejected() {
        server.expect(requestTo("https://api.deps.dev/v3/advisories/BIG")).andRespond(withSuccess("{\"a\":\""+"x".repeat(DepsDevClient.MAX_BYTES)+"\"}",MediaType.APPLICATION_JSON));
        server.expect(requestTo("https://api.deps.dev/v3/advisories/LIST")).andRespond(withSuccess("[]",MediaType.APPLICATION_JSON));
        assertEquals(413,assertThrows(DepsDevClient.ProviderFailure.class,()->client.advisory("BIG")).status);
        assertEquals(422,assertThrows(DepsDevClient.ProviderFailure.class,()->client.advisory("LIST")).status);
        server.verify();
    }

    @Test void aHostOutsideTheAllowlistIsNeverContacted() {
        var blocked=new DepsDevClient(new OutboundHttpClient(rest,OutboundHostPolicy.forTests("other=example.test")),policies,new ObjectMapper());
        assertEquals(502,assertThrows(DepsDevClient.ProviderFailure.class,()->blocked.advisory("GHSA-abcd")).status);
        server.verify();
    }

    @Test void rejectsUntrustedProjectUrlsBeforeNetworkAccess() {
        for(String url:List.of("https://evil.test/repo","localhost/private","github.com/a/b?redirect=evil","github.com/a/b#fragment"))
            assertThrows(IllegalArgumentException.class,()->client.project(url));
        server.verify();
    }

    @Test void parsesProviderBackoffWithoutRetryingBeforeTheRequestedTime() {
        var now=java.time.Instant.parse("2026-12-09T00:00:00Z");
        assertEquals(120,DepsDevClient.retryAfter("120",now));
        assertEquals(60,DepsDevClient.retryAfter("Wed, 09 Dec 2026 00:01:00 GMT",now));
        assertEquals(0,DepsDevClient.retryAfter("invalid",now));
        assertEquals(0,DepsDevClient.retryAfter("-1",now));
        assertEquals(0,DepsDevClient.retryAfter(null,now));
    }
}
