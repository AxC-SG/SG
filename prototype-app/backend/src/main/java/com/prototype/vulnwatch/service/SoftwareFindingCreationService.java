package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Finding;
import java.util.Objects;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Software policy adapter: application packages aggregate exposures; hosts retain exact component/CVE work items. */
@Service
public class SoftwareFindingCreationService {
    private final FindingCreationService creation;
    @org.springframework.beans.factory.annotation.Autowired
    private ApplicationComponentFindingService applicationComponents;
    public SoftwareFindingCreationService(FindingCreationService creation){this.creation=creation;}
    @Transactional
    public FindingCreationService.UpsertResult upsert(Finding candidate,FindingCreationService.ExistingFindingMutator mutator) {
        Objects.requireNonNull(candidate);Objects.requireNonNull(mutator);
        if(ApplicationComponentFindingService.eligibleKind(candidate))return applicationComponents.upsert(candidate,mutator);
        var identity=FindingIdentity.software(candidate.getTenant().getId(),Objects.requireNonNull(candidate.getAsset(), "Software finding asset is required").getId(),
                candidate.getComponent().getId(),candidate.getVulnerability().getId());
        return creation.upsert(candidate.getTenant(),identity,()->candidate,mutator);
    }
}
