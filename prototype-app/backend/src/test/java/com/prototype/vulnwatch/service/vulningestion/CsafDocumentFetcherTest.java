package com.prototype.vulnwatch.service.vulningestion;
import com.prototype.vulnwatch.client.http.*;
import org.junit.jupiter.api.Test;
import org.springframework.http.*;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.HttpClientErrorException;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

class CsafDocumentFetcherTest {
    @Test void rateLimitsReceiveACooldownAndHonorLongerProviderRetryAfter() throws Exception {
        var client=mock(OutboundHttpClient.class);
        var fetcher=new CsafDocumentFetcher(client,new OutboundPolicyFactory(new OutboundPolicyDefaults(0,3,300,60000,true,true)));
        ReflectionTestUtils.setField(fetcher,"csafDocumentFetchMaxAttempts",3);
        ReflectionTestUtils.setField(fetcher,"microsoftRequestIntervalMs",1100L);
        when(client.execute(anyString(),any(),any(),eq(String.class),anyString(),any(),any(),any())).thenAnswer(call -> {
            OutboundPolicy policy=call.getArgument(5);
            OutboundFailureClassifier<?> classifier=call.getArgument(6);
            assertEquals(1100L,policy.minRequestIntervalMs());
            var error=HttpClientErrorException.create(HttpStatus.TOO_MANY_REQUESTS,"Rate limited",new HttpHeaders(),new byte[0],java.nio.charset.StandardCharsets.UTF_8);
            var decision=classifier.classify(new OutboundFailureContext("https://msrc.microsoft.com/csaf/example.json","test",policy,error,1,3));
            assertTrue(decision.retryable());assertEquals(60000L,decision.retryDelayMs());
            var headers=new HttpHeaders();headers.set(HttpHeaders.RETRY_AFTER,"120");
            error=HttpClientErrorException.create(HttpStatus.TOO_MANY_REQUESTS,"Rate limited",headers,new byte[0],java.nio.charset.StandardCharsets.UTF_8);
            decision=classifier.classify(new OutboundFailureContext("https://msrc.microsoft.com/csaf/example.json","test",policy,error,1,3));
            assertEquals(120000L,decision.retryDelayMs());
            return CsafDocumentFetchResult.failure(3,"HTTP_429","provider cooldown");
        });
        assertFalse(fetcher.fetch("https://msrc.microsoft.com/csaf/example.json","microsoft").success());
    }
}
