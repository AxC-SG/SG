package com.prototype.vulnwatch.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class EuvdApiClientTest {
    @Test void exactScorePartitionRetainsFrozenDatesAndValidatesBounds() {
        var scan=new EuvdApiClient.Scan("https://example.test/search",100,"2024-08-04","2024-08-04");
        var partition=scan.withExactScore(75);
        assertEquals("7.5",partition.fromScore());assertEquals("7.5",partition.toScore());
        assertEquals(scan.fromUpdatedDate(),partition.fromUpdatedDate());
        assertEquals(scan.toUpdatedDate(),partition.toUpdatedDate());
        assertThrows(IllegalArgumentException.class,()->scan.withExactScore(-1));
        assertThrows(IllegalArgumentException.class,()->scan.withExactScore(101));
    }

    private final RestTemplate restTemplate = new RestTemplate();
    private final OutboundHttpClient outboundHttpClient = new OutboundHttpClient(restTemplate);
    private final OutboundPolicyFactory outboundPolicyFactory = new OutboundPolicyFactory(
            new OutboundPolicyDefaults(0L, 1, 1L, 60000L, true, true)
    );
    private final EuvdApiClient client = new EuvdApiClient(new ObjectMapper(), outboundHttpClient, outboundPolicyFactory);
    private MockRestServiceServer server;

    @BeforeEach
    void setUp() {
        server = MockRestServiceServer.createServer(restTemplate);
        ReflectionTestUtils.setField(client, "apiUrl", "https://euvdservices.enisa.europa.eu/api/search");
        ReflectionTestUtils.setField(client, "perPage", 50);
        ReflectionTestUtils.setField(client, "updatedWindowDays", 0);
        ReflectionTestUtils.setField(client, "clock", Clock.fixed(Instant.parse("2026-11-17T00:00:00Z"), ZoneOffset.UTC));
        ReflectionTestUtils.setField(client, "minRequestIntervalMs", 0L);
        ReflectionTestUtils.setField(client, "maxRetries", 1);
        ReflectionTestUtils.setField(client, "retryBaseBackoffMs", 1L);
    }

    @Test
    void fullBaselineUsesTheProviderPageLimitWithoutAnIncrementalDateWindow() {
        ReflectionTestUtils.setField(client, "perPage", 500);
        ReflectionTestUtils.setField(client, "updatedWindowDays", 7);
        var scan = client.baseline();
        org.junit.jupiter.api.Assertions.assertEquals(100, scan.pageSize());
        org.junit.jupiter.api.Assertions.assertNull(scan.fromUpdatedDate());
        org.junit.jupiter.api.Assertions.assertNull(scan.toUpdatedDate());
        var windows = client.baselineWindows();
        org.junit.jupiter.api.Assertions.assertEquals("1970-01-01",windows.get(0).fromUpdatedDate());
        org.junit.jupiter.api.Assertions.assertEquals("2026-11-17",windows.get(windows.size()-1).toUpdatedDate());
        for(int i=1;i<windows.size();i++) {
            org.junit.jupiter.api.Assertions.assertNull(windows.get(i).fromDate());
            org.junit.jupiter.api.Assertions.assertEquals(java.time.LocalDate.parse(windows.get(i-1).toUpdatedDate()).plusDays(1).toString(),windows.get(i).fromUpdatedDate());
            if(windows.get(i).fromUpdatedDate().compareTo("2024-01-01")>=0)
                org.junit.jupiter.api.Assertions.assertEquals(windows.get(i).fromUpdatedDate(),windows.get(i).toUpdatedDate());
        }
    }

    @Test void updatedDateBaselineIncludesAdvisoriesWithoutPublicationDates() {
        var scan=new EuvdApiClient.Scan("https://euvdservices.enisa.europa.eu/api/search",50,"2025-01-06","2025-01-06");
        server.expect(requestTo("https://euvdservices.enisa.europa.eu/api/search?fromScore=0&toScore=10&fromUpdatedDate=2025-01-06&toUpdatedDate=2025-01-06&page=0&size=50"))
            .andRespond(withSuccess("{\"total\":1,\"items\":[{\"id\":\"EUVD-2024-51254\",\"aliases\":\"CVE-2024-1000\",\"datePublished\":null,\"dateUpdated\":\"Jan 6, 2025, 2:38:44 PM\"}]}",MediaType.APPLICATION_JSON));
        var page=client.fetchPage(0,scan);
        assertEquals(1,page.records().size());
        assertNull(page.records().get(0).publishedAt());
        server.verify();
    }

    @Test
    void fetchPageSendsBrowserFriendlyJsonHeaders() {
        String responseBody = """
                {
                  "page": 0,
                  "size": 50,
                  "total": 0,
                  "items": []
                }
                """;

        server.expect(requestTo("https://euvdservices.enisa.europa.eu/api/search?fromScore=0&toScore=10&page=0&size=50"))
                .andExpect(method(HttpMethod.GET))
                .andExpect(header("Accept", "application/json, text/plain, */*"))
                .andExpect(header("User-Agent", "Mozilla/5.0 (compatible; VulnWatch/1.0; +https://euvd.enisa.europa.eu)"))
                .andExpect(header("Accept-Language", "en-US,en;q=0.9"))
                .andExpect(header("Origin", "https://euvd.enisa.europa.eu"))
                .andExpect(header("Referer", "https://euvd.enisa.europa.eu/apidoc"))
                .andRespond(withSuccess(responseBody, MediaType.APPLICATION_JSON));

        EuvdApiClient.EuvdPage page = client.fetchPage(0);

        assertEquals(0, page.records().size());
        assertEquals(0, page.totalResults());
        assertEquals(0, page.pageNumber());
        assertEquals(50, page.pageSize());
        server.verify();
    }

    @Test
    void missingTotalRemainsUnknownRatherThanOnePageSize() {
        server.expect(requestTo("https://euvdservices.enisa.europa.eu/api/search?fromScore=0&toScore=10&page=0&size=50"))
                .andRespond(withSuccess("{\"page\":0,\"size\":50,\"items\":[{\"id\":\"EUVD-1\"}]}", MediaType.APPLICATION_JSON));

        EuvdApiClient.EuvdPage page = client.fetchPage(0);

        assertEquals(1, page.records().size());
        assertNull(page.totalResults());
        server.verify();
    }

    @Test
    void blankAndUnrecognizedEnvelopesCannotCompleteAsEmptyPages() {
        String uri = "https://euvdservices.enisa.europa.eu/api/search?fromScore=0&toScore=10&page=0&size=50";
        server.expect(requestTo(uri)).andRespond(withSuccess(" ", MediaType.APPLICATION_JSON));
        server.expect(requestTo(uri)).andRespond(withSuccess("{}", MediaType.APPLICATION_JSON));

        assertThrows(RuntimeException.class, () -> client.fetchPage(0));
        assertThrows(RuntimeException.class, () -> client.fetchPage(0));
        server.verify();
    }

    @Test
    void presentMalformedTotalsCannotBeTreatedAsUnknown() {
        String uri = "https://euvdservices.enisa.europa.eu/api/search?fromScore=0&toScore=10&page=0&size=50";
        for (String total : new String[] {"null", "-1", "\"bad\"", "1.5"}) {
            server.expect(requestTo(uri)).andRespond(withSuccess(
                    "{\"total\":" + total + ",\"items\":[]}", MediaType.APPLICATION_JSON));
        }

        for (int i = 0; i < 4; i++) {
            assertThrows(RuntimeException.class, () -> client.fetchPage(0));
        }
        server.verify();
    }
}
