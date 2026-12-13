package com.prototype.vulnwatch.service.vulningestion;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import java.nio.file.*;
import java.io.*;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.web.client.RestTemplate;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.http.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;
import static org.junit.jupiter.api.Assertions.*;
class EpssSnapshotClientTest {
    @TempDir Path root;
    @Test void pinsTheOfficialDailyRedirectAndValidatesBeforeInstallingTheSnapshot() throws Exception {
        var client=new EpssSnapshotClient(OutboundHostPolicy.forTests("epss=epss.empiricalsecurity.com"),root.toString(),100,100);
        var rest=new RestTemplate();ReflectionTestUtils.setField(client,"http",rest);var server=MockRestServiceServer.bindTo(rest).build();
        server.expect(requestTo("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"))
                .andRespond(withStatus(HttpStatus.FOUND).header(HttpHeaders.LOCATION,"epss_scores-2026-12-10.csv.gz"));
        var bytes=new ByteArrayOutputStream();
        try(var zip=new GZIPOutputStream(bytes)) { zip.write("#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z\ncve,epss,percentile\nCVE-2026-1000,0.2,0.5\n".getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
        server.expect(requestTo("https://epss.empiricalsecurity.com/epss_scores-2026-12-10.csv.gz"))
                .andRespond(withSuccess(bytes.toByteArray(),MediaType.APPLICATION_OCTET_STREAM));
        try {
            var snapshot=client.acquire();assertEquals(1,snapshot.records());
            assertEquals("epss-"+snapshot.sha256()+".csv.gz",snapshot.file().getFileName().toString());
            assertArrayEquals(bytes.toByteArray(),Files.readAllBytes(snapshot.file()));
            assertEquals("2026-12-10T12:00:21Z",snapshot.date());
            try(var files=Files.list(root)) { assertEquals(1,files.count()); }
            server.verify();
        } finally { client.close(); }
    }
    @Test void rejectsRedirectsToPrivateHostsWithoutFollowingThem() throws Exception {
        var client=new EpssSnapshotClient(OutboundHostPolicy.forTests("epss=epss.empiricalsecurity.com"),root.toString(),100,100);
        var rest=new RestTemplate();ReflectionTestUtils.setField(client,"http",rest);var server=MockRestServiceServer.bindTo(rest).build();
        server.expect(requestTo("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"))
                .andRespond(withStatus(HttpStatus.FOUND).header(HttpHeaders.LOCATION,"https://127.0.0.1/epss_scores-2026-12-10.csv.gz"));
        try {
            assertThrows(IllegalArgumentException.class,client::acquire);server.verify();
            try(var files=Files.list(root)) { assertEquals(0,files.count()); }
        } finally { client.close(); }
    }
}
