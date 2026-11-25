package com.prototype.vulnwatch.repo;

import com.prototype.vulnwatch.domain.FindingExceptionPolicyRow;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FindingExceptionPolicyRepository
        extends JpaRepository<FindingExceptionPolicyRow, FindingExceptionPolicyRow.Key> {
    Optional<FindingExceptionPolicyRow> findByTenantIdAndFindingKindAndSeverity(
            UUID tenantId, String findingKind, String severity);
}
