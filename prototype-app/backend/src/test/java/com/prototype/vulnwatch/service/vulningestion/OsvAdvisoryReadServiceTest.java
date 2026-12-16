package com.prototype.vulnwatch.service.vulningestion;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.prototype.vulnwatch.repo.OsvAdvisoryRepository;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
class OsvAdvisoryReadServiceTest {
 @Test void coverageUsesBoundedAggregatesAndReportsActualEcosystemNames() {
  var repo=mock(OsvAdvisoryRepository.class);
  var npm=row("npm",2_000_000L,Instant.parse("2026-12-12T00:00:00Z"));
  var python=row("PyPI",500_000L,Instant.parse("2026-12-13T00:00:00Z"));
  var rust=row("crates.io",100_000L,null);
  when(repo.aggregateCoverage()).thenReturn(List.of(npm,python,rust));
  var coverage=new OsvAdvisoryReadService(repo).coverage();
  assertEquals(2_600_000L,coverage.totalAdvisories());
  assertEquals(500_000L,coverage.ecosystemCounts().get("PyPI"));
  assertEquals(100_000L,coverage.ecosystemCounts().get("crates.io"));
  assertEquals(Instant.parse("2026-12-13T00:00:00Z"),coverage.lastSyncedAt());
  verify(repo).aggregateCoverage();verifyNoMoreInteractions(repo);
 }
 @Test void emptyCoverageHasNoInventedTimestamp() {
  var repo=mock(OsvAdvisoryRepository.class);when(repo.aggregateCoverage()).thenReturn(List.of());
  var c=new OsvAdvisoryReadService(repo).coverage();assertEquals(0,c.totalAdvisories());assertNull(c.lastSyncedAt());assertTrue(c.ecosystemCounts().isEmpty());
 }
 private OsvAdvisoryRepository.CoverageRow row(String ecosystem,long count,Instant synced) {
  var row=mock(OsvAdvisoryRepository.CoverageRow.class);when(row.getEcosystem()).thenReturn(ecosystem);when(row.getAdvisoryCount()).thenReturn(count);when(row.getLastSyncedAt()).thenReturn(synced);return row;
 }
}
