package com.prototype.vulnwatch.service.vulningestion;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvSeverity;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class OsvCvssTest {
    @Test void calculatesCompleteVectorsRatherThanReadingVersionAsScore() {
        assertEquals(9.8, score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
        assertEquals(7.5, score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"));
        assertEquals(9.9, score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"));
        assertEquals(0, score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"));
    }
    @Test void missingAndUnsupportedMetricsRemainUnknown() {
        assertNull(OsvCvss.score(null));
        assertNull(OsvCvss.score(List.of(new OsvSeverity("CVSS_V3","CVSS:3.1/AV:N"))));
        assertNull(OsvCvss.score(List.of(new OsvSeverity("CVSS_V4","CVSS:4.0/AV:N"))));
    }
    private double score(String vector) { return OsvCvss.score(List.of(new OsvSeverity("CVSS_V3",vector))).value(); }
}
