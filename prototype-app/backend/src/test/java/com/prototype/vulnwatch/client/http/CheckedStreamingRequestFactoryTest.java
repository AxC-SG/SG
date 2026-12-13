package com.prototype.vulnwatch.client.http;

import java.io.*;
import java.net.*;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.core5.http.*;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class CheckedStreamingRequestFactoryTest {
    private OutboundHostPolicy policy(){return new OutboundHostPolicy("","",host->{try{return new InetAddress[]{InetAddress.getByName("93.184.216.34")};}catch(Exception e){throw new IllegalStateException(e);}});}
    @Test void closingAnEarlyStreamCancelsTheRequestBeforeClosingTheResponse() throws Exception {
        var client=mock(CloseableHttpClient.class);var response=mock(ClassicHttpResponse.class);var entity=mock(HttpEntity.class);
        when(response.getHeaders()).thenReturn(new Header[0]);when(response.getCode()).thenReturn(200);
        when(response.getEntity()).thenReturn(entity);when(entity.getContent()).thenReturn(new ByteArrayInputStream(new byte[100]));
        when(client.executeOpen(any(),any(),any())).thenReturn(response);
        var factory=new CheckedStreamingRequestFactory(policy(),client);
        var request=factory.createRequest(URI.create("https://osv-vulnerabilities.storage.googleapis.com/all.zip"),HttpMethod.GET);
        var result=request.execute();result.getBody().close();result.close();
        var captured=org.mockito.ArgumentCaptor.forClass(org.apache.hc.core5.http.ClassicHttpRequest.class);
        verify(client).executeOpen(any(),captured.capture(),any());
        assertTrue(((HttpUriRequestBase)captured.getValue()).isCancelled());verify(response,times(1)).close();
    }
    @Test void rejectsWritesAndUnrelatedBucketsBeforeNetworkAccess() {
        var client=mock(CloseableHttpClient.class);var factory=new CheckedStreamingRequestFactory(policy(),client);
        assertThrows(IllegalArgumentException.class,()->factory.createRequest(URI.create("https://osv-vulnerabilities.storage.googleapis.com/all.zip"),HttpMethod.POST));
        assertThrows(IllegalArgumentException.class,()->factory.createRequest(URI.create("https://unrelated.storage.googleapis.com/all.zip"),HttpMethod.GET));
        verifyNoInteractions(client);
    }
    @Test void epssTransportUsesItsOwnProviderAllowlist() {
        var client=mock(CloseableHttpClient.class);
        var factory=new CheckedStreamingRequestFactory(policy(),"epss",client);
        assertDoesNotThrow(()->factory.createRequest(URI.create("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"),HttpMethod.GET));
        assertThrows(IllegalArgumentException.class,()->factory.createRequest(URI.create("https://osv-vulnerabilities.storage.googleapis.com/all.zip"),HttpMethod.GET));
        verifyNoInteractions(client);
    }
}
