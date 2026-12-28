package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.FindingsFilterRequest;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

class FindingAnalyticsServiceTest {
    @Test
    void summaryUsesOneFilteredSnapshotForCountersAndBacklog() {
        var projection = mock(FindingListProjectionService.class);
        var tenant = new Tenant(); tenant.setId(UUID.randomUUID());
        var request = new FindingsFilterRequest();
        request.setSeverity(List.of("CRITICAL", "HIGH"));
        var filter = request.toFilter();
        when(projection.loadRows(tenant, filter)).thenReturn(List.of(
                row("CRITICAL", "OPEN", Instant.now().minusSeconds(86400)),
                row("HIGH", "OPEN", null),
                row("CRITICAL", "RESOLVED", Instant.now().minusSeconds(86400))));
        var summary = new FindingAnalyticsService(projection).getSummary(tenant, filter);
        assertEquals(2, summary.openCount());
        assertEquals(1, summary.criticalOpenCount());
        assertEquals(1, summary.overdueOpenCount());
        assertEquals(1, summary.noSlaOpenCount());
        verify(projection, times(1)).loadRows(tenant, filter);
    }

    private FindingListProjectionService.ProjectionRecord row(String severity, String status, Instant due) {
        return new FindingListProjectionService.ProjectionRecord(UUID.randomUUID(), severity, status,
                null, null, null, null, null, null, 1.0, null, null, null, null, null, due, "app", null,
                false, null, 3.0, Instant.now(), Instant.now(), Instant.now(), null, null);
    }
}
