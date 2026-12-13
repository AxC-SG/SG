package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.Flow;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.springframework.stereotype.Component;

/** Fixed-origin transport. Never follows provider-supplied links or redirects. */
@Component
public class DepsDevClient {
    static final int MAX_BYTES=2_000_000;
    private final HttpClient client;
    private final ObjectMapper mapper;
    @org.springframework.beans.factory.annotation.Autowired
    public DepsDevClient(ObjectMapper mapper) {
        this(mapper,HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build());
    }
    DepsDevClient(ObjectMapper mapper,HttpClient client) { this.mapper=mapper; this.client=client; }
    public JsonNode version(PackageCoordinate c) { return get(versionPath(c)); }
    public JsonNode advisory(String id) {
        if(id==null || !id.matches("[A-Za-z0-9._:-]{1,200}")) throw new IllegalArgumentException("Invalid advisory identifier");
        return get("advisories/"+encode(id));
    }
    public JsonNode requirements(PackageCoordinate c) {return get(versionPath(c)+":requirements");}
    public JsonNode dependencies(PackageCoordinate c) { return get(versionPath(c)+":dependencies"); }
    public JsonNode versions(PackageCoordinate c) { return get("systems/"+c.system()+"/packages/"+encode(c.name())); }
    public JsonNode project(String project) {
        validateProject(project);
        return get("projects/"+encode(project));
    }
    static void validateProject(String project) {
        if(project==null || project.getBytes(StandardCharsets.UTF_8).length>1000 || !project.matches("(github[.]com|gitlab[.]com|bitbucket[.]org)/[^?#]+")
                || project.chars().anyMatch(c -> Character.isISOControl(c) || Character.isWhitespace(c)))
            throw new IllegalArgumentException("Unsupported project identity");
    }
    static String versionPath(PackageCoordinate c) {
        return "systems/"+c.system()+"/packages/"+encode(c.name())+"/versions/"+encode(c.version());
    }
    private static String encode(String s) { return URLEncoder.encode(s,StandardCharsets.UTF_8).replace("+","%20"); }
    private JsonNode get(String path) {
        try {
            var response=client.send(HttpRequest.newBuilder(URI.create("https://api.deps.dev/v3/"+path))
                    .timeout(Duration.ofSeconds(15)).header("Accept","application/json").GET().build(),ignored -> new BoundedBody());
            if(response.statusCode()!=200) throw new ProviderFailure(response.statusCode(),retryAfter(response.headers().firstValue("Retry-After").orElse(""),java.time.Instant.now()));
            JsonNode value=mapper.readTree(response.body());
            if(value==null || !value.isObject()) throw new ProviderFailure(422);
            return value;
        } catch(ProviderFailure e) { throw e; }
        catch(InterruptedException e) { Thread.currentThread().interrupt(); throw new ProviderFailure(503); }
        catch(Exception e) { for(Throwable cause=e;cause!=null;cause=cause.getCause()) if(cause instanceof ProviderFailure failure) throw failure; throw new ProviderFailure(502); }
    }
    static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> delegate=HttpResponse.BodySubscribers.ofByteArray();
        private Flow.Subscription subscription;
        private long bytes;
        public CompletionStage<byte[]> getBody(){return delegate.getBody();}
        public void onSubscribe(Flow.Subscription value){subscription=value;delegate.onSubscribe(value);}
        public void onNext(List<ByteBuffer> buffers){
            for(ByteBuffer buffer:buffers) bytes+=buffer.remaining();
            if(bytes>MAX_BYTES){subscription.cancel();delegate.onError(new ProviderFailure(413));}
            else delegate.onNext(buffers);
        }
        public void onError(Throwable error){delegate.onError(error);}
        public void onComplete(){delegate.onComplete();}
    }
    static long retryAfter(String value,java.time.Instant now) {
        try {return Math.max(0,Long.parseLong(value.trim()));}
        catch(NumberFormatException e) {
            try {return Math.max(0,java.time.Duration.between(now,java.time.ZonedDateTime.parse(value,java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME).toInstant()).getSeconds());}
            catch(java.time.DateTimeException ignored){return 0;}
        }
    }
    public static class ProviderFailure extends RuntimeException {
        public final int status;
        public final long retryAfterSeconds;
        public ProviderFailure(int status) {this(status,0);}
        public ProviderFailure(int status,long retryAfterSeconds) { super("Package intelligence provider unavailable ("+status+")");this.status=status;this.retryAfterSeconds=retryAfterSeconds; }
    }
}
