package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OutboundFailureContext;
import com.prototype.vulnwatch.client.http.OutboundFailureDecision;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicy;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.stereotype.Component;

/**
 * Fixed-origin deps.dev transport over the shared outbound client: the {@code deps-dev} allowlist entry, the
 * private-address guard and no redirects. A provider-supplied link or redirect is never followed. One attempt per call;
 * the package intelligence worker owns backoff, using the provider's Retry-After.
 */
@Component
public class DepsDevClient {
    static final String ORIGIN="https://api.deps.dev/v3/";
    static final String PROVIDER="deps-dev";
    static final int MAX_BYTES=2_000_000;
    private final OutboundHttpClient http;
    private final OutboundPolicy policy;
    private final ObjectMapper mapper;

    public DepsDevClient(OutboundHttpClient http,OutboundPolicyFactory policies,ObjectMapper mapper) {
        this.http=http;this.mapper=mapper;this.policy=policies.forProvider(PROVIDER,0L,1,0L);
    }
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
        HttpHeaders headers=new HttpHeaders();headers.setAccept(List.of(MediaType.APPLICATION_JSON));
        ResponseEntity<JsonNode> response=http.exchangeExtracted(ORIGIN+path,HttpMethod.GET,new HttpEntity<>(headers),this::read,MAX_BYTES,
                "deps.dev request",policy,DepsDevClient::classify);
        return response.getBody();
    }

    private ResponseEntity<JsonNode> read(ClientHttpResponse response) throws IOException {
        int status=response.getStatusCode().value();
        if(status!=200) throw new ProviderFailure(status,retryAfter(response.getHeaders().getFirst(HttpHeaders.RETRY_AFTER),java.time.Instant.now()));
        if(response.getHeaders().getContentLength()>MAX_BYTES) throw new ProviderFailure(413);
        byte[] body=response.getBody().readNBytes(MAX_BYTES+1);
        if(body.length>MAX_BYTES) throw new ProviderFailure(413);
        JsonNode value;
        try { value=mapper.readTree(body); } catch(IOException e) { throw new ProviderFailure(422); }
        if(value==null || !value.isObject()) throw new ProviderFailure(422);
        return ResponseEntity.ok(value);
    }

    static OutboundFailureDecision<ProviderFailure> classify(OutboundFailureContext context) {
        for(Throwable cause=context.error();cause!=null;cause=cause.getCause())
            if(cause instanceof ProviderFailure failure) return OutboundFailureDecision.fail(failure);
        Integer status=context.statusCodeValue();
        if(status!=null) return OutboundFailureDecision.fail(new ProviderFailure(status,retryAfter(context.retryAfterHeader(),java.time.Instant.now())));
        return OutboundFailureDecision.fail(new ProviderFailure(context.isNetworkAccessError()?503:502));
    }

    static long retryAfter(String value,java.time.Instant now) {
        if(value==null) return 0;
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
