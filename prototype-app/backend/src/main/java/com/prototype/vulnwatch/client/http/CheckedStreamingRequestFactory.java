package com.prototype.vulnwatch.client.http;

import java.io.*;
import java.net.URI;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.util.Timeout;
import org.springframework.http.*;
import org.springframework.http.client.*;

/** Bulk GET transport: pinned DNS and immediate cancellation, without draining rejected archives. */
public final class CheckedStreamingRequestFactory implements ClientHttpRequestFactory,AutoCloseable {
    private final OutboundHostPolicy policy;
    private final CloseableHttpClient client;
    private final String provider;
    public CheckedStreamingRequestFactory(OutboundHostPolicy policy,long connectMs,long readMs) {
        this(policy,"osv",connectMs,readMs);
    }
    public CheckedStreamingRequestFactory(OutboundHostPolicy policy,String provider,long connectMs,long readMs) {
        this(policy,provider,HttpClients.custom().setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create()
            .setDnsResolver(new CheckedOutboundRequestFactory.CheckedDnsResolver(policy))
            .setDefaultConnectionConfig(ConnectionConfig.custom().setConnectTimeout(Timeout.ofMilliseconds(connectMs))
                .setSocketTimeout(Timeout.ofMilliseconds(readMs)).build()).build())
            .setDefaultRequestConfig(RequestConfig.custom().setConnectionRequestTimeout(Timeout.ofMilliseconds(connectMs))
                .setResponseTimeout(Timeout.ofMilliseconds(readMs)).build())
            .disableRedirectHandling().disableAutomaticRetries().disableCookieManagement().build());
    }
    CheckedStreamingRequestFactory(OutboundHostPolicy policy,CloseableHttpClient client) {this(policy,"osv",client);}
    CheckedStreamingRequestFactory(OutboundHostPolicy policy,String provider,CloseableHttpClient client) {this.policy=policy;this.provider=provider;this.client=client;}
    @Override public ClientHttpRequest createRequest(URI uri,HttpMethod method) {
        policy.validate(provider,uri);
        if(method!=HttpMethod.GET) throw new IllegalArgumentException("Bulk transport accepts GET only");
        return new ClientHttpRequest() {
            final HttpHeaders headers=new HttpHeaders();
            final java.util.Map<String,Object> attributes=new java.util.HashMap<>();
            @Override public java.util.Map<String,Object> getAttributes(){return attributes;}
            @Override public HttpMethod getMethod(){return method;}
            @Override public URI getURI(){return uri;}
            @Override public HttpHeaders getHeaders(){return headers;}
            @Override public OutputStream getBody(){return OutputStream.nullOutputStream();}
            @Override public ClientHttpResponse execute() throws IOException {
                var request=new HttpGet(uri);headers.forEach((key,values)->values.forEach(value->request.addHeader(key,value)));
                var response=client.executeOpen(null,request,null);
                var resultHeaders=new HttpHeaders();for(var header:response.getHeaders())resultHeaders.add(header.getName(),header.getValue());
                return new ClientHttpResponse() {
                    boolean closed;
                    @Override public HttpStatusCode getStatusCode(){return HttpStatusCode.valueOf(response.getCode());}
                    @Override public String getStatusText(){return response.getReasonPhrase();}
                    @Override public HttpHeaders getHeaders(){return resultHeaders;}
                    @Override public InputStream getBody() throws IOException {
                        return new FilterInputStream(response.getEntity().getContent()) {
                            @Override public void close(){closeResponse();}
                        };
                    }
                    private void closeResponse(){close();}
                    @Override public void close() {
                        if(closed)return;closed=true;
                        request.cancel();
                        try{response.close();}catch(IOException ignored){/* Already cancelled; never drain the archive. */}
                    }
                };
            }
        };
    }
    @Override public void close() throws IOException {client.close();}
}
