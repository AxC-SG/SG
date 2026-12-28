package com.prototype.vulnwatch.repo;

import com.prototype.vulnwatch.domain.CbomRelationship;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.repository.query.Param;

public interface CbomRelationshipRepository extends JpaRepository<CbomRelationship, UUID> {
    @Modifying
    void deleteBySourceBom_Id(UUID sourceBomId);
    /** Component-to-component relationships one CBOM document declares, and what its libraries merely offer, for evaluation. */
    @Query("""
            select r from CbomRelationship r
            where r.tenant.id = :tenantId and r.sourceBom.id = :sourceBomId
              and r.targetType = 'COMPONENT' and (r.sourceType = 'COMPONENT' or r.relationshipType = 'LIBRARY_CAPABILITY')
            order by r.id
            """)
    List<CbomRelationship> findComponentEdges(@Param("tenantId") UUID tenantId, @Param("sourceBomId") UUID sourceBomId);
    /**
     * Edges touching a node id whose type is one of {@code nodeTypes}. The types let PostgreSQL use the source and
     * target indexes, which lead with the type; the caller still matches exact type and id pairs.
     */
    @Query("""
            select r from CbomRelationship r
            where r.tenant.id = :tenantId
              and ((r.sourceType in :nodeTypes and r.sourceId in :nodeIds)
                or (r.targetType in :nodeTypes and r.targetId in :nodeIds))
              and (:relationshipType is null or r.relationshipType = :relationshipType)
            order by r.id
            """)
    List<CbomRelationship> findAdjacent(@Param("tenantId") UUID tenantId,
                                        @Param("nodeTypes") Collection<String> nodeTypes,
                                        @Param("nodeIds") Collection<UUID> nodeIds,
                                        @Param("relationshipType") String relationshipType);
}
