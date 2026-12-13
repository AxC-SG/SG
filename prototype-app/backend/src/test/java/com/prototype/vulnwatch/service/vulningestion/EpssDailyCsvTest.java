package com.prototype.vulnwatch.service.vulningestion;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class EpssDailyCsvTest {
    @Test void preservesDateModelAndZeroScoresWithoutInventingMissingScores() throws Exception {
        var snapshot=read("CVE-2026-1000,0,0.2\nCVE-2026-1001,0.75,0.99\n");
        assertEquals("v2026.06.15",snapshot.model());
        assertEquals("2026-12-10T12:00:21Z",snapshot.published().toString());
        assertEquals(0,snapshot.scores().get("CVE-2026-1000").probability());
        assertNull(snapshot.scores().get("CVE-2026-9999"));
    }
    @Test void invalidProbabilitiesAndDuplicateIdsInvalidateTheEntireSnapshot() {
        assertThrows(IOException.class,()->read("CVE-2026-1000,NaN,0.1\n"));
        assertThrows(IOException.class,()->read("CVE-2026-1000,1.01,0.1\n"));
        assertThrows(IOException.class,()->read("CVE-2026-1000,0.5,1.1\n"));
        assertThrows(IOException.class,()->read("CVE-2026-1000,0.5,0.1\nCVE-2026-1000,0.2,0.2\n"));
    }
    private EpssDailyCsv.Snapshot read(String rows) throws Exception {
        var bytes=new ByteArrayOutputStream();
        try(var gzip=new GZIPOutputStream(bytes)) { gzip.write(("#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z\ncve,epss,percentile\n"+rows).getBytes(StandardCharsets.UTF_8)); }
        return EpssDailyCsv.read(new ByteArrayInputStream(bytes.toByteArray()));
    }
}
