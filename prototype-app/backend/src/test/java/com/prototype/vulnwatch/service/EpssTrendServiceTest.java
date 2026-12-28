package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

class EpssTrendServiceTest {
    @Test
    void cachesHistoricalScoresButRecomputesDeltaForEachCurrentScoreAndDate() throws Exception {
        var client = mock(OutboundHttpClient.class);
        var service = new EpssTrendService(client, mock(OutboundPolicyFactory.class), new ObjectMapper());
        ReflectionTestUtils.setField(service, "epssBaseUrl", "https://example.test/epss");
        when(client.exchange(anyString(), eq(HttpMethod.GET), any(), eq(String.class), anyString(), isNull(), any()))
                .thenReturn(ResponseEntity.ok("{\"data\":[{\"cve\":\"CVE-2025-12345\",\"epss\":\"0.2\"}]}"));
        var date = Instant.parse("2026-12-25T12:00:00Z");
        assertEquals(0.3, service.fetchSevenDayDelta("CVE-2025-12345", 0.5, date), 0.00001);
        assertEquals(0.6, service.fetchSevenDayDelta("cve-2025-12345", 0.8, date), 0.00001);
        verify(client, times(1)).exchange(anyString(), any(), any(), eq(String.class), anyString(), isNull(), any());
        service.fetchSevenDayDelta("CVE-2025-12345", 0.5, date.plusSeconds(86400));
        verify(client, times(2)).exchange(anyString(), any(), any(), eq(String.class), anyString(), isNull(), any());
    }

    @Test
    void temporarilyCachesProviderFailuresInsteadOfRepeatingThemOnEveryView() throws Exception {
        var client = mock(OutboundHttpClient.class);
        var service = new EpssTrendService(client, mock(OutboundPolicyFactory.class), new ObjectMapper());
        ReflectionTestUtils.setField(service, "epssBaseUrl", "https://example.test/epss");
        when(client.exchange(anyString(), eq(HttpMethod.GET), any(), eq(String.class), anyString(), isNull(), any()))
                .thenThrow(new IllegalStateException("Provider unavailable"));
        var date = Instant.parse("2026-12-25T12:00:00Z");
        assertNull(service.fetchSevenDayDelta("CVE-2025-12345", 0.5, date));
        assertNull(service.fetchSevenDayDelta("CVE-2025-12345", 0.5, date));
        verify(client, times(1)).exchange(anyString(), any(), any(), eq(String.class), anyString(), isNull(), any());
    }
}
