package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class DepsDevClientTest {
    @Test void cancelsOversizedBodiesBeforeBufferingThem() {
        var subscriber=new DepsDevClient.BoundedBody();var subscription=mock(Flow.Subscription.class);
        subscriber.onSubscribe(subscription);subscriber.onNext(List.of(ByteBuffer.allocate(DepsDevClient.MAX_BYTES+1)));
        verify(subscription).cancel();assertTrue(subscriber.getBody().toCompletableFuture().isCompletedExceptionally());
    }
    @Test void parsesProviderBackoffWithoutRetryingBeforeTheRequestedTime() {
        var now=java.time.Instant.parse("2026-12-09T00:00:00Z");
        assertEquals(120,DepsDevClient.retryAfter("120",now));
        assertEquals(60,DepsDevClient.retryAfter("Wed, 09 Dec 2026 00:01:00 GMT",now));
        assertEquals(0,DepsDevClient.retryAfter("invalid",now));
        assertEquals(0,DepsDevClient.retryAfter("-1",now));
    }
    @Test void acceptsBoundedBodiesAndCompletesExactly() throws Exception {
        var subscriber=new DepsDevClient.BoundedBody();subscriber.onSubscribe(mock(Flow.Subscription.class));
        subscriber.onNext(List.of(ByteBuffer.wrap("{}".getBytes(java.nio.charset.StandardCharsets.UTF_8))));subscriber.onComplete();
        assertEquals("{}",new String(subscriber.getBody().toCompletableFuture().get(),java.nio.charset.StandardCharsets.UTF_8));
    }
    @Test void rejectsUntrustedProjectUrlsBeforeNetworkAccess() {
        var client=mock(HttpClient.class);var adapter=new DepsDevClient(new ObjectMapper(),client);
        for(String url:List.of("https://evil.test/repo","localhost/private","github.com/a/b?redirect=evil","github.com/a/b#fragment"))
            assertThrows(IllegalArgumentException.class,()->adapter.project(url));
        verifyNoInteractions(client);
    }
    @Test void fixedOriginRequestEncodesNamesAndDoesNotAcceptRedirectsAsEvidence() throws Exception {
        var client=mock(HttpClient.class);HttpResponse<byte[]> response=mock(HttpResponse.class);
        when(response.headers()).thenReturn(HttpHeaders.of(java.util.Map.of(),(a,b)->true));
        when(response.statusCode()).thenReturn(302);when(response.body()).thenReturn("{}".getBytes());
        when(client.send(any(),any(HttpResponse.BodyHandler.class))).thenReturn(response);
        var failure=assertThrows(DepsDevClient.ProviderFailure.class,()->new DepsDevClient(new ObjectMapper(),client).version(new PackageCoordinate("NPM","@scope/name","1")));
        assertEquals(302,failure.status);
        var request=org.mockito.ArgumentCaptor.forClass(HttpRequest.class);verify(client).send(request.capture(),any());
        assertEquals("api.deps.dev",request.getValue().uri().getHost());assertTrue(request.getValue().uri().toString().contains("%40scope%2Fname"));
        assertTrue(request.getValue().timeout().isPresent());
    }
}
