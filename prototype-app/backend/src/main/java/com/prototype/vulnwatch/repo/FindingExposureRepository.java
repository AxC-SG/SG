package com.prototype.vulnwatch.repo;
import com.prototype.vulnwatch.domain.FindingExposure;
import org.springframework.data.jpa.repository.*;
import java.util.*;
public interface FindingExposureRepository extends JpaRepository<FindingExposure,UUID> {
    @EntityGraph(attributePaths={"component","component.asset","vulnerability","finding"})
    List<FindingExposure> findByTenantIdAndFinding_Id(UUID tenant,UUID finding);
    @EntityGraph(attributePaths={"component","vulnerability","finding"})
    List<FindingExposure> findByTenantIdAndComponent_Id(UUID tenant,UUID component);
}
