package com.prototype.vulnwatch.service.vulningestion;

import com.prototype.vulnwatch.client.http.CheckedOutboundRequestFactory;
import com.prototype.vulnwatch.client.http.CheckedStreamingRequestFactory;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

/** Owner-side daily CSV acquisition. No tenant package inventory is sent to FIRST. */
@Service
public class EpssSnapshotClient {
    public record Dataset(Path file,String sha256,String date,String model,int records) {}
    private static final URI CURRENT=URI.create("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz");
    private final OutboundHostPolicy hosts;
    private final CheckedStreamingRequestFactory factory;
    private final RestTemplate http;
    private final String directory;
    public EpssSnapshotClient(OutboundHostPolicy hosts,
            @Value("${app.vulnerability-ingestion.archive-directory:}") String directory,
            @Value("${app.http.connect-timeout-ms:5000}") long connect,
            @Value("${app.http.read-timeout-ms:30000}") long read) {
        this.hosts=hosts;this.directory=directory;
        factory=new CheckedStreamingRequestFactory(hosts,"epss",connect,read);http=new RestTemplate(factory);
        http.setErrorHandler(new org.springframework.web.client.DefaultResponseErrorHandler() {
            @Override public void handleError(URI uri,HttpMethod method,org.springframework.http.client.ClientHttpResponse response) throws java.io.IOException {
                throw new java.io.IOException("EPSS snapshot returned HTTP "+response.getStatusCode().value());
            }
        });
    }
    @jakarta.annotation.PreDestroy void close() throws java.io.IOException { factory.close(); }
    public Dataset acquire() throws Exception {
        if(directory==null || directory.isBlank())throw new IllegalStateException("Owner archive directory is required for full EPSS ingestion");
        Path root=Path.of(directory).toRealPath();
        Path temporary=Files.createTempFile(root,"epss-download-",".csv.gz");
        try {
            URI uri=CURRENT;
            for(int hop=0;hop<3;hop++) {
                hosts.validate("epss",uri);
                long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.MINUTES.toNanos(5);
                URI next=http.execute(uri,HttpMethod.GET,null,response->{
                    if(response.getStatusCode().is3xxRedirection()) {
                        URI location=response.getHeaders().getLocation();
                        if(location==null)throw new java.io.IOException("EPSS redirect has no location");
                        return location;
                    }
                    try(var bounded=CheckedOutboundRequestFactory.bounded(response,32L*1024*1024,deadline);
                        var output=Files.newOutputStream(temporary)) { bounded.getBody().transferTo(output); }
                    return null;
                });
                if(next==null)break;
                URI resolved=uri.resolve(next).normalize();
                if(!"https".equals(resolved.getScheme()) || !CURRENT.getHost().equals(resolved.getHost())
                        || resolved.getPort()!=-1 || resolved.getRawUserInfo()!=null || resolved.getRawQuery()!=null || resolved.getRawFragment()!=null
                        || !resolved.getPath().matches("/epss_scores-[0-9]{4}-[0-9]{2}-[0-9]{2}\\.csv\\.gz"))
                    throw new IllegalArgumentException("EPSS redirect left its official daily archive path");
                uri=resolved;
                if(hop==2)throw new IllegalStateException("EPSS redirect limit reached");
            }
            EpssDailyCsv.Snapshot snapshot;
            try(var input=Files.newInputStream(temporary)) { snapshot=EpssDailyCsv.read(input); }
            var digest=MessageDigest.getInstance("SHA-256");
            try(var input=Files.newInputStream(temporary)) { input.transferTo(new DigestOutputStream(java.io.OutputStream.nullOutputStream(),digest)); }
            String sha=HexFormat.of().formatHex(digest.digest());
            Path pinned=root.resolve("epss-"+sha+".csv.gz");
            Files.move(temporary,pinned,java.nio.file.StandardCopyOption.ATOMIC_MOVE,java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            return new Dataset(pinned,sha,snapshot.published().toString(),snapshot.model(),snapshot.scores().size());
        } finally { Files.deleteIfExists(temporary); }
    }
}
