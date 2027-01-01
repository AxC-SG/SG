package com.prototype.vulnwatch.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class EolApiClientTest {

    private final RestTemplate restTemplate = new RestTemplate();
    private final OutboundHttpClient outboundHttpClient = new OutboundHttpClient(restTemplate);
    private final OutboundPolicyFactory outboundPolicyFactory = new OutboundPolicyFactory(
            new OutboundPolicyDefaults(0L, 1, 1L, 60000L, true, true)
    );
    private final EolApiClient client = new EolApiClient(outboundHttpClient, outboundPolicyFactory, new ObjectMapper());
    private MockRestServiceServer server;

    @BeforeEach
    void setUp() {
        server = MockRestServiceServer.createServer(restTemplate);
        ReflectionTestUtils.setField(client, "baseUrl", "https://endoflife.date/api/v1");
        ReflectionTestUtils.setField(client, "minRequestIntervalMs", 0L);
        ReflectionTestUtils.setField(client, "maxRetries", 1);
        ReflectionTestUtils.setField(client, "retryBaseBackoffMs", 1L);
    }

    @Test
    void fetchProductReleasesConditionalTreats304AsNotModified() {
        server.expect(requestTo("https://endoflife.date/api/v1/products/nginx"))
                .andExpect(method(HttpMethod.GET))
                .andExpect(header("If-Modified-Since", "Wed, 01 Jan 2025 00:00:00 GMT"))
                .andRespond(withStatus(HttpStatus.NOT_MODIFIED));

        EolApiClient.EolReleaseFetchResult result = client.fetchProductReleasesConditional(
                "nginx",
                "Wed, 01 Jan 2025 00:00:00 GMT"
        );

        assertTrue(result.notModified());
        assertTrue(result.cycles().isEmpty());
        server.verify();
    }

    @Test
    void fetchProductReleasesConditionalTreats404AsSkipped() {
        server.expect(requestTo("https://endoflife.date/api/v1/products/missing-slug"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withStatus(HttpStatus.NOT_FOUND));

        EolApiClient.EolReleaseFetchResult result = client.fetchProductReleasesConditional("missing-slug", null);

        assertTrue(result.notModified());
        assertTrue(result.cycles().isEmpty());
        server.verify();
    }

    @Test
    void catalogReadsIdentifiersFromTheFullProductList() {
        server.expect(requestTo("https://endoflife.date/api/v1/products/full"))
                .andRespond(org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess("""
                        {"schema_version":"1.2.1","result":[
                          {"name":"spring-boot","aliases":["springboot"],"label":"Spring Boot","identifiers":[
                            {"type":"purl","id":"pkg:maven/org.springframework.boot/spring-boot"},
                            {"type":"cpe","id":"cpe:/a:vmware:spring_boot"},{"type":"cpe","id":"cpe:2.3:a:vmware:spring_boot"},
                            {"type":"repology","id":"spring-boot"}],"releases":[]},
                          {"name":"old","aliases":[],"label":"Old","identifiers":{"purl":"pkg:npm/old"}}]}
                        """, org.springframework.http.MediaType.APPLICATION_JSON));

        var products = client.fetchAllProducts();

        assertEquals(java.util.List.of("pkg:maven/org.springframework.boot/spring-boot", "cpe:/a:vmware:spring_boot",
                "cpe:2.3:a:vmware:spring_boot"), products.get(0).identifiers());
        assertEquals("cpe:2.3:a:vmware:spring_boot", products.get(0).cpe());
        assertEquals(java.util.List.of("springboot"), products.get(0).aliases());
        assertEquals("pkg:npm/old", products.get(1).purl());
    }

    @Test
    void releasesParseTheCurrentAndTheOldFormat() {
        server.expect(requestTo("https://endoflife.date/api/v1/products/nodejs"))
                .andRespond(org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess("""
                        {"result":{"name":"nodejs","releases":[
                          {"name":"26","releaseDate":"2026-05-05","isLts":true,"isEoas":false,"eoasFrom":"2027-10-27",
                           "isEol":false,"eolFrom":"2029-04-30","isEoes":null,"eoesFrom":"2030-01-01","isDiscontinued":true,
                           "latest":{"name":"26.15.1","date":"2026-12-17","link":"https://example.test/26"}},
                          {"cycle":"8","support":"2019-01-01","extendedSupport":"2020-06-01","eol":"2019-12-31","lts":true,"latest":"8.17.0",
                           "latestReleaseDate":"2019-12-17","link":"https://example.test/8"},
                          {"name":"1","isEol":true,"eolFrom":null,"latest":null}]}}
                        """, org.springframework.http.MediaType.APPLICATION_JSON));

        var cycles = client.fetchProductReleases("nodejs");

        var current = cycles.get(0);
        assertEquals("26.15.1", current.latestVersion());
        assertEquals(java.time.LocalDate.parse("2026-12-17"), current.latestReleaseDate());
        assertEquals("https://example.test/26", current.officialSourceUrl());
        assertEquals(java.time.LocalDate.parse("2027-10-27"), current.supportEndDate());
        assertEquals(java.time.LocalDate.parse("2030-01-01"), current.extendedSupportDate());
        assertTrue(current.lts() && current.discontinued() && !current.isEol());
        var old = cycles.get(1);
        assertEquals("8.17.0", old.latestVersion());
        assertEquals(java.time.LocalDate.parse("2019-01-01"), old.supportEndDate());
        assertEquals("https://example.test/8", old.officialSourceUrl());
        assertTrue(old.lts() && old.isEol());
        assertTrue(cycles.get(2).isEol());
        assertEquals(null, cycles.get(2).latestVersion());
    }
}
