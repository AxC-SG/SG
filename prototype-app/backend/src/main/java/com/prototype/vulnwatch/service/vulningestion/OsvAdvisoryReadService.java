package com.prototype.vulnwatch.service.vulningestion;

import com.prototype.vulnwatch.domain.OsvAdvisoryEntity;
import com.prototype.vulnwatch.repo.OsvAdvisoryRepository;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class OsvAdvisoryReadService {
    private final OsvAdvisoryRepository repository;

    @Transactional(readOnly = true)
    public List<OsvAdvisoryEntity> findByPackage(String ecosystem, String packageName) {
        return repository.findByEcosystemAndPackageName(ecosystem, packageName);
    }

    @Transactional(readOnly = true)
    public Coverage coverage() {
        Map<String, Long> ecosystemCounts = new HashMap<>();
        long total=0;
        Instant lastSyncTime=null;
        for (var row : repository.aggregateCoverage()) {
            String ecosystem=row.getEcosystem()==null ? "UNKNOWN" : row.getEcosystem();
            ecosystemCounts.merge(ecosystem,row.getAdvisoryCount(),Long::sum);
            total+=row.getAdvisoryCount();
            Instant synced=row.getLastSyncedAt();
            if(synced!=null && (lastSyncTime==null || synced.isAfter(lastSyncTime))) lastSyncTime=synced;
        }
        return new Coverage(ecosystemCounts, total, lastSyncTime);
    }

    public record Coverage(Map<String, Long> ecosystemCounts, long totalAdvisories, Instant lastSyncedAt) { }
}
