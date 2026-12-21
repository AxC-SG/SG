package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.BomIngestionRecord;
import com.prototype.vulnwatch.domain.BomStatus;
import com.prototype.vulnwatch.domain.BomType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.BomIngestionRecordRepository;
import com.prototype.vulnwatch.service.AuditEventService;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Tenant PQC policy changes (plan B6): a new profile selection or library override applies at once, so
 * the tenant's active CBOMs are re-evaluated in the same transaction and their findings restamped, and
 * application readiness is recomputed.
 */
@Service
public class CbomPolicyService {

    public record ProfileChange(PqcPolicyProfileService.Selection selection, int reevaluatedCboms) { }

    private final PqcPolicyProfileService profiles;
    private final CryptoLibraryCatalogService libraries;
    private final CbomIngestionService ingestion;
    private final BomIngestionRecordRepository boms;
    private final AuditEventService audit;
    private final CbomApplicationReadinessService readiness;

    public CbomPolicyService(PqcPolicyProfileService profiles, CryptoLibraryCatalogService libraries,
                             CbomIngestionService ingestion, BomIngestionRecordRepository boms, AuditEventService audit,
                             CbomApplicationReadinessService readiness) {
        this.readiness = readiness;
        this.profiles = profiles;
        this.libraries = libraries;
        this.ingestion = ingestion;
        this.boms = boms;
        this.audit = audit;
    }

    @Transactional
    public ProfileChange selectProfile(Tenant tenant, String profileId, PqcPolicyProfileService.Overrides overrides,
                                       Integer maxEvidenceAgeDays, String actor) {
        PqcPolicyProfileService.Selection selection = profiles.update(tenant, profileId, overrides, maxEvidenceAgeDays, actor);
        int reevaluated = 0;
        for (BomIngestionRecord bom : boms.findByTenant_IdAndStatus(tenant.getId(), BomStatus.ACTIVE)) {
            if (bom.getBomType() != BomType.CBOM) continue;
            ingestion.reevaluate(tenant, bom);
            reevaluated++;
        }
        audit.record("cbom.policy_profile.updated", "tenant", tenant.getId().toString(),
                "{\"profileId\":\"" + selection.profileId() + "\",\"profileVersion\":" + selection.profileVersion()
                        + ",\"reevaluatedCboms\":" + reevaluated + "}");
        return new ProfileChange(selection, reevaluated);
    }

    @Transactional
    public List<CryptoLibraryCatalogService.Override> replaceLibraryOverrides(Tenant tenant,
            List<CryptoLibraryCatalogService.Override> overrides, String actor) {
        List<CryptoLibraryCatalogService.Override> saved = libraries.replaceOverrides(tenant, overrides, actor);
        // Library status is read from SBOM components too, so every application is recomputed (oldest first, bounded;
        // the nightly reconcile finishes a larger tenant).
        readiness.recomputeAll(tenant);
        audit.record("cbom.library_overrides.updated", "tenant", tenant.getId().toString(), "{\"count\":" + saved.size() + "}");
        return saved;
    }
}
