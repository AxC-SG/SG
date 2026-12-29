package com.prototype.vulnwatch.repo;
import com.prototype.vulnwatch.domain.CbomAssessmentRun;
import java.util.*;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
public interface CbomAssessmentRunRepository extends JpaRepository<CbomAssessmentRun,UUID> {
    List<CbomAssessmentRun> findByTenant_IdAndBom_IdOrderByCreatedAtDesc(UUID tenantId,UUID bomId,Pageable pageable);
    boolean existsByBom_IdAndStatusIn(UUID bomId,Collection<String> statuses);
    /** The latest successful run of an artifact under this package, evaluator and profile; an unrecorded profile was version 1. */
    @org.springframework.data.jpa.repository.Query("""
        select r from CbomAssessmentRun r
         where r.bom.id = :bomId and r.rulePackageDigest = :digest and r.evaluatorVersion = :evaluatorVersion and r.status = 'SUCCEEDED'
           and ((r.profileId = :profileId and r.profileVersion = :profileVersion) or (r.profileId is null and :profileVersion = 1))
         order by r.createdAt desc limit 1
        """)
    Optional<CbomAssessmentRun> findCurrent(@org.springframework.data.repository.query.Param("bomId") UUID bomId,
            @org.springframework.data.repository.query.Param("digest") String digest,
            @org.springframework.data.repository.query.Param("evaluatorVersion") String evaluatorVersion,
            @org.springframework.data.repository.query.Param("profileId") String profileId,
            @org.springframework.data.repository.query.Param("profileVersion") int profileVersion);
    Optional<CbomAssessmentRun> findFirstByTenant_IdAndBom_IdAndStatusOrderByCreatedAtDesc(UUID tenantId,UUID bomId,String status);
    /** Artifacts that already have a successful run under the given package digest, evaluator and profile. */
    @org.springframework.data.jpa.repository.Query("""
        select distinct r.bom.id from CbomAssessmentRun r
         where r.tenant.id = :tenantId and r.rulePackageDigest = :digest
           and r.evaluatorVersion = :evaluatorVersion and r.status = 'SUCCEEDED'
           and ((r.profileId = :profileId and r.profileVersion = :profileVersion) or (r.profileId is null and :profileVersion = 1))
        """)
    Set<UUID> findAssessedBomIds(@org.springframework.data.repository.query.Param("tenantId") UUID tenantId,
            @org.springframework.data.repository.query.Param("digest") String digest,
            @org.springframework.data.repository.query.Param("evaluatorVersion") String evaluatorVersion,
            @org.springframework.data.repository.query.Param("profileId") String profileId,
            @org.springframework.data.repository.query.Param("profileVersion") int profileVersion);
}
