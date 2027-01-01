package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.ApplicabilityState;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.ComponentVulnerabilityState;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.BomIngestionRecord;
import com.prototype.vulnwatch.domain.BomStatus;
import com.prototype.vulnwatch.domain.BomType;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.InventoryComponentStatus;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.EolRelease;
import com.prototype.vulnwatch.dto.ApplicationCveResponse;
import com.prototype.vulnwatch.dto.ApplicationRiskResponse;
import com.prototype.vulnwatch.dto.BomComponentCveSummary;
import com.prototype.vulnwatch.dto.BomComponentDetailResponse;
import com.prototype.vulnwatch.dto.BomComponentSummaryResponse;
import com.prototype.vulnwatch.dto.BomDashboardBreakdownItemResponse;
import com.prototype.vulnwatch.dto.EolReleaseSummary;
import com.prototype.vulnwatch.dto.BomDashboardResponse;
import com.prototype.vulnwatch.dto.BomComponentResponse;
import com.prototype.vulnwatch.dto.BomDetailResponse;
import com.prototype.vulnwatch.dto.BomInspectionResponse;
import com.prototype.vulnwatch.dto.BomInventoryItemResponse;
import com.prototype.vulnwatch.dto.BomLineageItemResponse;
import com.prototype.vulnwatch.dto.BomSupportMatrixResponse;
import com.prototype.vulnwatch.dto.BomWorkflowSummaryResponse;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.BomComponentRepository;
import com.prototype.vulnwatch.repo.BomComponentEvidenceRepository;
import com.prototype.vulnwatch.repo.BomComponentVulnerabilityLinkRepository;
import com.prototype.vulnwatch.repo.BomComponentWorkflowRepository;
import com.prototype.vulnwatch.repo.BomIngestionRecordRepository;
import com.prototype.vulnwatch.repo.ComponentVulnerabilityStateRepository;
import com.prototype.vulnwatch.repo.EolReleaseRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class BomInventoryReadService {

    private final BomIngestionRecordRepository bomRecordRepository;
    private final com.prototype.vulnwatch.repo.BomSourceRepository bomSourceRepository;
    private final BomComponentRepository bomComponentRepository;
    private final BomComponentEvidenceRepository bomComponentEvidenceRepository;
    private final BomComponentVulnerabilityLinkRepository bomComponentVulnerabilityLinkRepository;
    private final BomComponentWorkflowRepository bomComponentWorkflowRepository;
    private final SbomParserService sbomParserService;
    private final AssetRepository assetRepository;
    private final InventoryComponentRepository inventoryComponentRepository;
    private final ComponentVulnerabilityStateRepository componentVulnerabilityStateRepository;
    private final EolReleaseRepository eolReleaseRepository;
    private final FindingRepository findingRepository;
    private final BomContributionService bomContributionService;
    private final com.prototype.vulnwatch.repo.BomComponentContributionRepository contributions;
    /** Ecosystem marker on BOM Components rows that are CBOM cryptographic assets. */
    public static final String CRYPTO_ECOSYSTEM = "crypto";

    @org.springframework.beans.factory.annotation.Autowired
    private org.springframework.jdbc.core.JdbcTemplate evaluationJdbc;
    @org.springframework.beans.factory.annotation.Autowired
    private com.prototype.vulnwatch.packageintel.TenantPackageIntelligenceService packageIntelligence;
    /** Share of the crypto risk score that counts towards the application risk score (0 to 1); the crypto score itself is always reported separately. */
    @org.springframework.beans.factory.annotation.Value("${app.cbom.crypto-risk-weight:0.5}")
    private double cryptoRiskWeight = 0.5;
    private final com.prototype.vulnwatch.service.cbom.CbomRiskScorer cryptoScorer = new com.prototype.vulnwatch.service.cbom.CbomRiskScorer();
    private final com.prototype.vulnwatch.service.cbom.CbomIngestionService cbomIngestionService;
    private final com.prototype.vulnwatch.repo.CbomComponentRepository cbomComponentRepository;
    private final com.prototype.vulnwatch.service.cbom.CbomReadService cbomReadService;
    private final com.prototype.vulnwatch.repo.CbomRiskFindingRepository cbomRiskFindingRepository;

    public BomInventoryReadService(
            BomIngestionRecordRepository bomRecordRepository,
            com.prototype.vulnwatch.repo.BomSourceRepository bomSourceRepository,
            BomComponentRepository bomComponentRepository,
            BomComponentEvidenceRepository bomComponentEvidenceRepository,
            BomComponentVulnerabilityLinkRepository bomComponentVulnerabilityLinkRepository,
            BomComponentWorkflowRepository bomComponentWorkflowRepository,
            SbomParserService sbomParserService,
            AssetRepository assetRepository,
            InventoryComponentRepository inventoryComponentRepository,
            ComponentVulnerabilityStateRepository componentVulnerabilityStateRepository,
            EolReleaseRepository eolReleaseRepository,
            FindingRepository findingRepository,
            BomContributionService bomContributionService,
            com.prototype.vulnwatch.repo.BomComponentContributionRepository contributions,
            com.prototype.vulnwatch.service.cbom.CbomIngestionService cbomIngestionService,
            com.prototype.vulnwatch.repo.CbomComponentRepository cbomComponentRepository,
            com.prototype.vulnwatch.service.cbom.CbomReadService cbomReadService,
            com.prototype.vulnwatch.repo.CbomRiskFindingRepository cbomRiskFindingRepository
    ) {
        this.bomRecordRepository = bomRecordRepository;
        this.bomSourceRepository = bomSourceRepository;
        this.bomComponentRepository = bomComponentRepository;
        this.bomComponentEvidenceRepository = bomComponentEvidenceRepository;
        this.bomComponentVulnerabilityLinkRepository = bomComponentVulnerabilityLinkRepository;
        this.bomComponentWorkflowRepository = bomComponentWorkflowRepository;
        this.sbomParserService = sbomParserService;
        this.assetRepository = assetRepository;
        this.inventoryComponentRepository = inventoryComponentRepository;
        this.componentVulnerabilityStateRepository = componentVulnerabilityStateRepository;
        this.eolReleaseRepository = eolReleaseRepository;
        this.findingRepository = findingRepository;
        this.bomContributionService = bomContributionService;
        this.contributions = contributions;
        this.cbomIngestionService = cbomIngestionService;
        this.cbomComponentRepository = cbomComponentRepository;
        this.cbomReadService = cbomReadService;
        this.cbomRiskFindingRepository = cbomRiskFindingRepository;
    }

    @Transactional(readOnly = true)
    public List<BomInventoryItemResponse> listInventory(Tenant tenant, int page, int size) {
        Pageable pageable = PageRequest.of(page, Math.min(size, 200));
        List<BomIngestionRecord> records = bomRecordRepository
                .findByTenant_IdAndStatusOrderByIngestedAtDesc(tenant.getId(), BomStatus.ACTIVE, pageable);
        return records.stream().map(this::toInventoryItem).toList();
    }

    @Transactional(readOnly = true)
    public BomDashboardResponse getDashboard(Tenant tenant) {
        List<BomIngestionRecord> records = bomRecordRepository.findByTenant_IdAndStatus(tenant.getId(), BomStatus.ACTIVE);
        List<UUID> bomIds = records.stream().map(BomIngestionRecord::getId).toList();
        if (bomIds.isEmpty()) {
            return new BomDashboardResponse(0, 0, 0, 0, 0, 0, 0, 0, List.of(), List.of(), List.of(), List.of());
        }
        List<com.prototype.vulnwatch.domain.BomComponent> components = bomComponentRepository.findByBomIdInAndActiveTrue(bomIds);
        List<UUID> componentIds = components.stream().map(com.prototype.vulnwatch.domain.BomComponent::getId).toList();
        Map<UUID, Integer> evidenceCountByComponent = toCountMap(
                bomComponentEvidenceRepository.findByBomComponentIdIn(componentIds),
                com.prototype.vulnwatch.domain.BomComponentEvidence::getBomComponentId
        );
        Map<UUID, Integer> vulnerabilityCountByComponent = toCountMap(
                bomComponentVulnerabilityLinkRepository.findByBomComponentIdIn(componentIds),
                com.prototype.vulnwatch.domain.BomComponentVulnerabilityLink::getBomComponentId
        );
        List<com.prototype.vulnwatch.domain.BomComponentWorkflow> workflows = bomComponentWorkflowRepository.findByBomComponentIdIn(componentIds);
        Map<UUID, String> latestWorkflowStatus = workflows.stream().collect(Collectors.toMap(
                com.prototype.vulnwatch.domain.BomComponentWorkflow::getBomComponentId,
                workflow -> workflow.getWorkflowStatus().name(),
                (left, right) -> right
        ));
        // A CBOM keeps its assets in cbom_components, so bom_components alone undercounts it.
        List<UUID> cbomIds = records.stream()
                .filter(record -> record.getBomType() == BomType.CBOM)
                .map(BomIngestionRecord::getId)
                .toList();
        long cbomAssetCount = cbomIds.isEmpty()
                ? 0
                : cbomComponentRepository.countActiveBySourceBomIds(tenant.getId(), cbomIds);
        long componentCount = components.size() + cbomAssetCount;
        long evidenceCount = evidenceCountByComponent.values().stream().mapToLong(Integer::longValue).sum();
        long vulnerabilityLinkCount = vulnerabilityCountByComponent.values().stream().mapToLong(Integer::longValue).sum();
        long correlatedComponentCount = components.stream()
                .filter(component -> vulnerabilityCountByComponent.getOrDefault(component.getId(), 0) > 0)
                .count();
        long openRemediationCount = workflows.stream()
                .filter(workflow -> workflow.getWorkflowStatus() == com.prototype.vulnwatch.domain.BomWorkflowStatus.REMEDIATION_OPEN)
                .count();
        return new BomDashboardResponse(
                records.size(),
                componentCount,
                evidenceCount,
                vulnerabilityLinkCount,
                correlatedComponentCount,
                workflows.size(),
                openRemediationCount,
                records.stream().map(record -> coalesce(record.getSourceSystem(), record.getSourceType() != null ? record.getSourceType().name() : null))
                        .filter(value -> value != null && !value.isBlank())
                        .distinct()
                        .count(),
                toBreakdown(records.stream().collect(Collectors.groupingBy(
                        record -> record.getBomType() != null ? record.getBomType().name() : "UNKNOWN",
                        Collectors.counting()
                ))),
                toBreakdown(records.stream().collect(Collectors.groupingBy(
                        record -> record.getSpecFamily() != null ? record.getSpecFamily().name() : "UNKNOWN",
                        Collectors.counting()
                ))),
                toBreakdown(records.stream().collect(Collectors.groupingBy(
                        record -> {
                            String value = coalesce(record.getSourceSystem(), record.getSourceType() != null ? record.getSourceType().name() : null);
                            return value == null || value.isBlank() ? "UNKNOWN" : value;
                        },
                        Collectors.counting()
                ))),
                toBreakdown(workflows.stream().collect(Collectors.groupingBy(
                        workflow -> workflow.getWorkflowStatus().name(),
                        Collectors.counting()
                )))
        );
    }

    @Transactional(readOnly = true)
    public List<BomLineageItemResponse> getLineage(Tenant tenant, UUID bomId) {
        BomIngestionRecord seed = bomRecordRepository.findById(bomId)
                .filter(r -> r.getTenant().getId().equals(tenant.getId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "BOM record not found"));
        Map<UUID, BomIngestionRecord> byId = bomRecordRepository.findByTenant_IdOrderByIngestedAtDesc(tenant.getId(), PageRequest.of(0, 500))
                .stream()
                .collect(Collectors.toMap(BomIngestionRecord::getId, Function.identity(), (left, right) -> left));
        List<BomLineageItemResponse> lineage = new java.util.ArrayList<>();
        BomIngestionRecord cursor = seed;
        while (cursor != null) {
            lineage.add(toLineageItem(cursor));
            UUID previousId = cursor.getPreviousBomId();
            cursor = previousId != null ? byId.get(previousId) : null;
        }
        UUID forward = seed.getSupersededBy();
        while (forward != null) {
            BomIngestionRecord next = byId.get(forward);
            if (next == null) {
                break;
            }
            lineage.add(0, toLineageItem(next));
            forward = next.getSupersededBy();
        }
        return lineage;
    }

    @Transactional(readOnly = true)
    public List<com.prototype.vulnwatch.dto.CbomBomAssetResponse> getCbomAssets(Tenant tenant, UUID bomId) {
        bomRecordRepository.findById(bomId)
                .filter(r -> r.getTenant().getId().equals(tenant.getId()))
                .filter(r -> r.getBomType() == BomType.CBOM)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "CBOM record not found"));
        return cbomReadService.listAssetsForBom(tenant, bomId);
    }

    @Transactional(readOnly = true)
    public BomSupportMatrixResponse getSupportMatrix() {
        return sbomParserService.supportMatrix();
    }

    @Transactional(readOnly = true)
    public BomDetailResponse getDetail(Tenant tenant, UUID bomId) {
        BomIngestionRecord record = bomRecordRepository.findById(bomId)
                .filter(r -> r.getTenant().getId().equals(tenant.getId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "BOM record not found"));

        List<com.prototype.vulnwatch.domain.BomComponent> allBomComponents =
                bomComponentRepository.findByBomIdAndActiveTrue(bomId);
        List<com.prototype.vulnwatch.domain.BomComponent> bomComponents =
                allBomComponents.stream().limit(500).toList();
        List<UUID> componentIds = bomComponents.stream().map(com.prototype.vulnwatch.domain.BomComponent::getId).toList();
        Map<UUID, Integer> evidenceCountByComponent = toCountMap(
                bomComponentEvidenceRepository.findByBomComponentIdIn(componentIds),
                com.prototype.vulnwatch.domain.BomComponentEvidence::getBomComponentId
        );
        Map<UUID, Integer> vulnerabilityCountByComponent = toCountMap(
                bomComponentVulnerabilityLinkRepository.findByBomComponentIdIn(componentIds),
                com.prototype.vulnwatch.domain.BomComponentVulnerabilityLink::getBomComponentId
        );
        List<UUID> allComponentIds = allBomComponents.stream()
                .map(com.prototype.vulnwatch.domain.BomComponent::getId).toList();
        Map<UUID, String> workflowStatusByComponent = bomComponentWorkflowRepository.findByBomComponentIdIn(allComponentIds)
                .stream()
                .collect(Collectors.toMap(
                        com.prototype.vulnwatch.domain.BomComponentWorkflow::getBomComponentId,
                        workflow -> workflow.getWorkflowStatus().name(),
                        (left, right) -> right
                ));
        List<BomComponentResponse> components = bomComponents.stream()
                .map(component -> toComponentResponse(component, vulnerabilityCountByComponent, evidenceCountByComponent, workflowStatusByComponent))
                .toList();
        List<BomWorkflowSummaryResponse> workflowSummary = allBomComponents.stream()
                .collect(Collectors.groupingBy(
                        component -> workflowStatusByComponent.getOrDefault(component.getId(), component.getWorkflowStatus().name()),
                        Collectors.counting()
                ))
                .entrySet()
                .stream()
                .sorted(Map.Entry.comparingByKey())
                .map(entry -> new BomWorkflowSummaryResponse(entry.getKey(), entry.getValue()))
                .toList();
        long evidenceCount = bomComponentEvidenceRepository.countByBomId(bomId);
        long vulnerabilityLinkCount = bomComponentVulnerabilityLinkRepository.countByBomId(bomId);
        Set<UUID> linkedComponentIds = bomComponentVulnerabilityLinkRepository.findByBomIdIn(List.of(bomId))
                .stream().map(com.prototype.vulnwatch.domain.BomComponentVulnerabilityLink::getBomComponentId)
                .collect(Collectors.toSet());
        long correlatedComponentCount = allBomComponents.stream()
                .filter(component -> linkedComponentIds.contains(component.getId())).count();
        BomInspectionResponse inspection = sbomParserService.inspectResolved(
                record.getFormat() != null ? record.getFormat().name() : null,
                record.getFormatVersion(),
                record.getSpecFamily() != null ? record.getSpecFamily().name() : null,
                record.getDocumentFormat() != null ? record.getDocumentFormat().name() : null
        );

        return new BomDetailResponse(
                record.getId(),
                record.getAssetId(),
                record.getBomType() != null ? record.getBomType().name() : null,
                record.getFormat() != null ? record.getFormat().name() : null,
                record.getFormatVersion(),
                record.getSpecFamily() != null ? record.getSpecFamily().name() : null,
                record.getDocumentFormat() != null ? record.getDocumentFormat().name() : null,
                record.getSerialNumber(),
                record.getSupplier(),
                record.getSourceMethod(),
                record.getSourceType() != null ? record.getSourceType().name() : null,
                record.getSourceSystem(),
                record.getSourceReference(),
                record.getSourceUrl(),
                record.getChecksumSha256(),
                inspection,
                componentCountFor(record, allBomComponents.size()),
                evidenceCount,
                vulnerabilityLinkCount,
                correlatedComponentCount,
                record.getStatus().name(),
                record.getIngestedAt(),
                record.getIngestedBy(),
                workflowSummary,
                components
        );
    }

    @Transactional
    public void softDelete(Tenant tenant, UUID bomId) {
        BomIngestionRecord record = bomRecordRepository.findById(bomId)
                .filter(r -> r.getTenant().getId().equals(tenant.getId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "BOM record not found"));
        if (record.getSourceId() != null) {
            var source = bomSourceRepository.findForUpdate(record.getSourceId()).orElseThrow();
            // Deletion invalidates any captured reconciliation revision, under the upload lock.
            if (bomId.equals(source.getCurrentBomId())) {
                source.setRevision(source.getRevision() + 1);
                bomSourceRepository.save(source);
            }
        }
        bomComponentRepository.softDeleteByBomId(bomId);
        // Withdraw the evidence this document carried, without inferring that anything is
        // absent. Finding status deliberately survives: deleting the document that reported a
        // vulnerable component is not evidence the vulnerability was remediated.
        bomContributionService.withdrawForDeletedDocument(record);
        if (record.getBomType() == BomType.CBOM) {
            // A CBOM's cryptographic assets and findings live in their own tables, so
            // soft-deleting bom_components does not reach them; deleting a CBOM previously
            // left its components active and its findings' evidence standing.
            cbomIngestionService.deactivateBySourceBomId(bomId);
        }
        record.setStatus(BomStatus.SUPERSEDED);
        bomRecordRepository.save(record);
        if (record.getBomType() == BomType.CBOM) {
            cbomIngestionService.refreshReadiness(tenant, record.getAssetId());
        }
    }

    private Map<UUID,String> completedSoftwareEvaluations(Tenant tenant) {
        if(evaluationJdbc==null) return Map.of();
        var results=new HashMap<UUID,String>();
        evaluationJdbc.query("""
            select distinct on (e.unit_id) e.unit_id,e.outcome
            from bom_evaluation_items e
            join bom_evaluation_jobs j on j.id=e.job_id and j.tenant_id=e.tenant_id and j.status='SUCCEEDED'
            join bom_ingestion_records b on b.id=j.bom_id and b.tenant_id=j.tenant_id and b.status='ACTIVE'
            join inventory_components c on c.id=e.unit_id and c.tenant_id=e.tenant_id and c.component_status='ACTIVE'
            where e.tenant_id=? and e.unit_kind='SOFTWARE' and e.status='DONE'
            and e.input_fingerprint=%s
            order by e.unit_id,e.evaluated_at desc,j.completed_at desc
            """.formatted(BomCorrelationStatus.fingerprintSql("c")),rs -> {results.put(rs.getObject("unit_id",UUID.class),rs.getString("outcome"));},tenant.getId());
        return results;
    }

    /** Direct dependency identities from active tenant BOMs; no upstream inference. */
    private Map<UUID, List<String>> directDependencyKeys(Tenant tenant) {
        if (evaluationJdbc == null) return Map.of();
        var result = new HashMap<UUID, List<String>>();
        // Resolve each source occurrence once, rather than running a correlated claim
        // lookup for every dependency edge (one component can have thousands of edges).
        evaluationJdbc.query("""
            with supported_claims as materialized (
                select claim.bom_id, claim.bom_component_id, inventory.id as inventory_id, inventory.purl
                from bom_component_contributions claim
                join inventory_components inventory on inventory.id=claim.inventory_component_id
                    and inventory.tenant_id=claim.tenant_id and inventory.component_status='ACTIVE'
                join bom_ingestion_records b on b.id=claim.bom_id and b.tenant_id=claim.tenant_id
                    and b.source_id=claim.source_id and b.asset_id=inventory.asset_id and b.status='ACTIVE'
                where claim.tenant_id=? and claim.contribution_state='SUPPORTED'
            ), mapped_occurrences as materialized (
                select source.id as source_id, claim.inventory_id
                from bom_components source
                join supported_claims claim on claim.bom_id=source.bom_id and claim.bom_component_id=source.id
                where source.tenant_id=? and source.is_active=true
                union
                select source.id as source_id, claim.inventory_id
                from bom_components source
                join supported_claims claim on claim.bom_id=source.bom_id and claim.purl=source.purl
                where source.tenant_id=? and source.is_active=true and nullif(trim(source.purl),'') is not null
            )
            select distinct coalesce(occurrence.inventory_id, source.id) as component_id,
                   coalesce(target.purl, target.id::text, edge.bom_id::text || ':' || edge.target_ref) as dependency_key
            from bom_component_relationships edge
            join bom_ingestion_records b on b.id=edge.bom_id and b.tenant_id=edge.tenant_id and b.status='ACTIVE'
            join bom_components source on source.id=edge.source_component_id and source.tenant_id=edge.tenant_id and source.is_active=true
            left join mapped_occurrences occurrence on occurrence.source_id=source.id
            left join bom_components target on target.id=edge.target_component_id and target.tenant_id=edge.tenant_id
            where edge.tenant_id=? and edge.relationship_type='DEPENDS_ON'
            """, rs -> {
                result.computeIfAbsent(rs.getObject("component_id", UUID.class), key -> new ArrayList<>())
                        .add(rs.getString("dependency_key"));
            }, tenant.getId(), tenant.getId(), tenant.getId(), tenant.getId());
        return result;
    }

    /** Every relationship of each cryptographic asset, as its Relationships tab lists them (CbomVisibilityService). */
    private Map<UUID, List<com.prototype.vulnwatch.dto.CbomVisibilityDtos.Relationship>> cryptoRelationships(Tenant tenant) {
        if (evaluationJdbc == null) return Map.of();
        var result = new HashMap<UUID, List<com.prototype.vulnwatch.dto.CbomVisibilityDtos.Relationship>>();
        evaluationJdbc.query("""
            select r.component_id, r.direction, r.relationship_type, r.other_type, r.other_id,
                   coalesce(c.name, a.name) as other_name, r.evidence_kind
            from (
                select source_id as component_id, 'OUTBOUND' as direction, relationship_type, target_type as other_type,
                       target_id as other_id, evidence_kind
                from cbom_relationships where tenant_id=? and source_type='COMPONENT'
                union all
                select target_id, 'INBOUND', relationship_type, source_type, source_id, evidence_kind
                from cbom_relationships where tenant_id=? and target_type='COMPONENT'
            ) r
            left join cbom_components c on r.other_type='COMPONENT' and c.id=r.other_id
            left join assets a on r.other_type='ASSET' and a.id=r.other_id
            order by r.direction, r.relationship_type, other_name, r.other_id
            """, rs -> {
                result.computeIfAbsent(rs.getObject("component_id", UUID.class), key -> new ArrayList<>())
                        .add(new com.prototype.vulnwatch.dto.CbomVisibilityDtos.Relationship(rs.getString("direction"),
                                rs.getString("relationship_type"), rs.getString("other_type"), rs.getObject("other_id", UUID.class),
                                rs.getString("other_name"), rs.getString("evidence_kind")));
            }, tenant.getId(), tenant.getId());
        return result;
    }

    @Transactional(readOnly = true)
    public List<BomComponentSummaryResponse> getBomComponentSummaries(Tenant tenant, int page, int size) {
        List<BomComponentSummaryResponse> summaries = getAllBomComponentSummaries(tenant);
        int boundedSize = Math.max(1, Math.min(size, 2000));
        int fromIndex = (int) Math.min((long) Math.max(0, page) * boundedSize, summaries.size());
        return summaries.subList(fromIndex, Math.min(fromIndex + boundedSize, summaries.size()));
    }

    /** The grid needs all rows for cross-source grouping and facets; build them only once. */
    @Transactional(readOnly = true)
    public List<BomComponentSummaryResponse> getAllBomComponentSummaries(Tenant tenant) {
        return getAllBomComponentSummaries(tenant, null);
    }

    @Transactional(readOnly = true)
    public List<BomComponentSummaryResponse> getAllBomComponentSummaries(Tenant tenant, UUID applicationId) {
        List<BomIngestionRecord> activeBomRecords = bomRecordRepository
                .findByTenant_IdAndStatus(tenant.getId(), BomStatus.ACTIVE).stream()
                .filter(b -> applicationId == null || applicationId.equals(b.getAssetId())).toList();
        Map<UUID, BomIngestionRecord> bomRecordById = activeBomRecords.stream()
                .collect(Collectors.toMap(BomIngestionRecord::getId, Function.identity()));
        Map<UUID, List<String>> bomTypesByComponent = activeComponentBomTypes(tenant);

        List<InventoryComponent> inventoryComponents = currentClaims(applicationId == null
                ? inventoryComponentRepository.findActiveApplicationComponentsWithAsset(tenant.getId(), InventoryComponentStatus.ACTIVE)
                : inventoryComponentRepository.findActiveApplicationComponentsWithAsset(tenant.getId(), InventoryComponentStatus.ACTIVE, applicationId));
        List<UUID> inventoryComponentIds = inventoryComponents.stream().map(InventoryComponent::getId).toList();
        Map<UUID,String> completedEvaluations = completedSoftwareEvaluations(tenant);
        Map<UUID, List<ComponentVulnerabilityState>> statesByComponent = new HashMap<>();
        if (!inventoryComponentIds.isEmpty()) {
            componentVulnerabilityStateRepository
                    .findWithVulnerabilityByTenantIdAndComponentIds(tenant.getId(), inventoryComponentIds)
                    .forEach(s -> statesByComponent
                            .computeIfAbsent(s.getComponent().getId(), k -> new ArrayList<>())
                            .add(s));
        }
        Map<UUID, List<com.prototype.vulnwatch.domain.Finding>> findingsByComponent = new HashMap<>();
        if (!inventoryComponentIds.isEmpty()) {
            findingRepository.findOpenByTenantAndComponentIds(tenant.getId(), inventoryComponentIds).stream().filter(f -> f.getIntelligenceMergedIntoId()==null).forEach(f -> findingsByComponent.computeIfAbsent(f.getComponent().getId(),ignored -> new ArrayList<>()).add(f));
            for (var parent : findingRepository.findGroupedByComponents(tenant.getId(),inventoryComponentIds)) {
                try { for (var exposure : new com.fasterxml.jackson.databind.ObjectMapper().readTree(parent.getEvidence()).path("exposures")) {
                    UUID id=UUID.fromString(exposure.path("componentId").asText());
                    if (!inventoryComponentIds.contains(id)) continue;
                    var values=findingsByComponent.computeIfAbsent(id,ignored -> new ArrayList<>());
                    if(values.stream().noneMatch(f -> f.getId().equals(parent.getId()))) values.add(parent);
                }} catch (java.io.IOException error) { throw new IllegalStateException("Invalid grouped finding evidence",error); }
            }
        }

        Map<UUID, List<String>> dependencyKeys = directDependencyKeys(tenant);
        Map<UUID, com.prototype.vulnwatch.dto.PackageLifecycle> packageLifecycles =
                packageIntelligence == null ? Map.of() : packageIntelligence.lifecycles(tenant);
        List<BomComponentSummaryResponse> summaries = new ArrayList<>();
        inventoryComponents.forEach(c -> {
            List<ComponentVulnerabilityState> states = statesByComponent.getOrDefault(c.getId(), List.of());
            List<ComponentVulnerabilityState> applicable = states.stream()
                    .filter(s -> s.getApplicabilityState() == ApplicabilityState.APPLICABLE)
                    .toList();
            int critical = (int) applicable.stream()
                    .filter(s -> "CRITICAL".equals(s.getVulnerability().getSeverity())).count();
            int high = (int) applicable.stream()
                    .filter(s -> "HIGH".equals(s.getVulnerability().getSeverity())).count();
            int medium = (int) applicable.stream()
                    .filter(s -> "MEDIUM".equals(s.getVulnerability().getSeverity())).count();
            int low = (int) applicable.stream()
                    .filter(s -> "LOW".equals(s.getVulnerability().getSeverity())).count();

            String correlationState = BomCorrelationStatus.resolve(states.stream().map(ComponentVulnerabilityState::getApplicabilityState).toList(),completedEvaluations.get(c.getId()),c.getPurl());

            List<String> bomTypes = bomTypesByComponent.getOrDefault(c.getId(), List.of());
            double score = computeApplicationRiskScore(critical, high, medium, low);

            List<com.prototype.vulnwatch.domain.Finding> componentFindings =
                    findingsByComponent.getOrDefault(c.getId(), List.of());
            int findingCount = componentFindings.size();
            int criticalFindingCount = (int) componentFindings.stream()
                    .filter(finding -> "CRITICAL".equals(resolvedFindingSeverity(finding))).count();
            int highFindingCount = (int) componentFindings.stream()
                    .filter(finding -> "HIGH".equals(resolvedFindingSeverity(finding))).count();

            summaries.add(new BomComponentSummaryResponse(
                    c.getId().toString(),
                    c.getPackageName(),
                    c.getVersion(),
                    c.getPurl(),
                    c.getEcosystem(),
                    c.getLicense(),
                    c.getAsset().getId().toString(),
                    c.getAsset().getName(),
                    bomTypes,
                    Boolean.TRUE.equals(c.getIsEol()),
                    c.getEolDate() != null ? c.getEolDate().toString() : null,
                    critical, high, medium, low, applicable.size(),
                    correlationState,
                    toApplicationRiskLevel(score),
                    findingCount,
                    criticalFindingCount,
                    highFindingCount,
                    c.getBomEvidenceState() == null ? null : c.getBomEvidenceState().name(),
                    dependencyKeys.getOrDefault(c.getId(), List.of()),
                    false,
                    null,
                    eolStatus(c),
                    eolSource(c),
                    packageLifecycles.get(c.getId())
            ));
        });

        List<UUID> activeBomIds = activeBomRecords.stream().map(BomIngestionRecord::getId).toList();
        List<com.prototype.vulnwatch.domain.BomComponent> bomComponents = activeBomIds.isEmpty()
                ? List.of()
                : bomComponentRepository.findByBomIdInAndActiveTrue(activeBomIds);
        List<UUID> bomComponentIds = bomComponents.stream()
                .map(com.prototype.vulnwatch.domain.BomComponent::getId)
                .toList();
        Map<UUID, Integer> vulnerabilityCountByComponent = toCountMap(
                bomComponentVulnerabilityLinkRepository.findByBomComponentIdIn(bomComponentIds),
                com.prototype.vulnwatch.domain.BomComponentVulnerabilityLink::getBomComponentId
        );
        Map<UUID, List<com.prototype.vulnwatch.domain.Finding>> linkedFindings =
                linkedOpenFindings(tenant, bomComponentIds);
        Map<UUID, Asset> assetById = assetRepository.findAllById(activeBomRecords.stream()
                        .map(BomIngestionRecord::getAssetId)
                        .filter(java.util.Objects::nonNull)
                        .distinct()
                        .toList())
                .stream()
                .collect(Collectors.toMap(Asset::getId, Function.identity()));

        // Hide document entries only when a persisted, standing contribution points to
        // an inventory row already represented in this response. Preserve source evidence.
        Set<UUID> representedBomEntries = representedBomEntries(tenant,activeBomIds,inventoryComponentIds);

        bomComponents.forEach(component -> {
            if (representedBomEntries.contains(component.getId())) return;
            BomIngestionRecord record = bomRecordById.get(component.getBomId());
            if (record == null) {
                return;
            }
            Asset asset = record.getAssetId() != null ? assetById.get(record.getAssetId()) : null;
            int vulnerabilityCount = vulnerabilityCountByComponent.getOrDefault(component.getId(), 0);
            summaries.add(new BomComponentSummaryResponse(
                    component.getId().toString(),
                    component.getName(),
                    component.getVersion(),
                    component.getPurl(),
                    ecosystemFor(component),
                    component.getLicense(),
                    asset != null ? asset.getId().toString() : null,
                    asset != null ? asset.getName() : "Unassigned",
                    List.of(record.getBomType() != null ? record.getBomType().name() : "UNKNOWN"),
                    false,
                    null,
                    0, 0, 0, 0, vulnerabilityCount,
                    vulnerabilityCount > 0 ? "DOCUMENT_LINK" : "NOT_EVALUATED",
                    vulnerabilityCount > 0 ? "UNKNOWN" : "NONE",
                    linkedFindings.getOrDefault(component.getId(), List.of()).size(),
                    (int) linkedFindings.getOrDefault(component.getId(), List.of()).stream()
                            .filter(f -> "CRITICAL".equals(resolvedFindingSeverity(f))).count(),
                    (int) linkedFindings.getOrDefault(component.getId(), List.of()).stream()
                            .filter(f -> "HIGH".equals(resolvedFindingSeverity(f))).count(),
                    // A BOM component that resolved to no inventory component has no evidence
                    // state: the state describes a component's presence, and this row is a
                    // document entry that was never mapped to one.
                    null,
                    dependencyKeys.getOrDefault(component.getId(), List.of())
            ));
        });

        addCbomAssetRows(tenant, activeBomRecords, assetById, summaries);

        summaries.sort(Comparator
                .comparing(BomComponentSummaryResponse::packageName, String.CASE_INSENSITIVE_ORDER)
                .thenComparing(response -> response.version() != null ? response.version() : ""));
        return summaries;
    }

    /**
     * A CBOM's cryptographic assets live in cbom_components, not bom_components, so they get their
     * own rows here. The ecosystem is the fixed marker {@link #CRYPTO_ECOSYSTEM}; the grid keys off it.
     */
    private void addCbomAssetRows(
            Tenant tenant,
            List<BomIngestionRecord> activeBomRecords,
            Map<UUID, Asset> assetById,
            List<BomComponentSummaryResponse> summaries
    ) {
        Map<UUID, BomIngestionRecord> cbomRecords = activeBomRecords.stream()
                .filter(record -> record.getBomType() == BomType.CBOM)
                .collect(Collectors.toMap(BomIngestionRecord::getId, Function.identity()));
        if (cbomRecords.isEmpty()) {
            return;
        }
        List<com.prototype.vulnwatch.domain.CbomComponent> assets = cbomComponentRepository
                .findByTenant_IdAndSourceBom_IdInAndActiveTrue(tenant.getId(), cbomRecords.keySet());
        Map<UUID, List<com.prototype.vulnwatch.domain.CbomRiskFinding>> openFindings = assets.isEmpty()
                ? Map.of()
                : cbomRiskFindingRepository
                        .findByTenant_IdAndComponent_IdIn(tenant.getId(), assets.stream().map(com.prototype.vulnwatch.domain.CbomComponent::getId).toList())
                        .stream()
                        .filter(f -> f.getStatus() == com.prototype.vulnwatch.domain.CbomFindingStatus.OPEN
                                && f.getEvidenceState()!=com.prototype.vulnwatch.domain.BomEvidenceState.WITHDRAWN)
                        .collect(Collectors.groupingBy(f -> f.getComponent().getId()));
        var relationships = cryptoRelationships(tenant);
        var certificateDate = java.time.LocalDate.now(java.time.ZoneOffset.UTC);
        for (com.prototype.vulnwatch.domain.CbomComponent asset : assets) {
            BomIngestionRecord record = cbomRecords.get(asset.getSourceBom().getId());
            Asset application = record.getAssetId() != null ? assetById.get(record.getAssetId()) : null;
            List<com.prototype.vulnwatch.domain.CbomRiskFinding> findings = openFindings.getOrDefault(asset.getId(), List.of());
            double score = findings.isEmpty()?0.0:cryptoScorer.scoreComponent(asset,findings).doubleValue();
            summaries.add(new BomComponentSummaryResponse(
                    asset.getId().toString(),
                    asset.getName(),
                    null,
                    null,
                    CRYPTO_ECOSYSTEM,
                    null,
                    application != null ? application.getId().toString() : null,
                    application != null ? application.getName() : "Unassigned",
                    List.of(BomType.CBOM.name()),
                    false,
                    null,
                    0, 0, 0, 0, 0,
                    "NOT_EVALUATED",
                    toApplicationRiskLevel(score),
                    findings.size(),
                    (int) findings.stream().filter(f -> f.getSeverity() == com.prototype.vulnwatch.domain.CbomRiskSeverity.CRITICAL).count(),
                    (int) findings.stream().filter(f -> f.getSeverity() == com.prototype.vulnwatch.domain.CbomRiskSeverity.HIGH).count(),
                    null,
                    List.of(),
                    com.prototype.vulnwatch.service.cbom.CbomCertificateLifecycle.isExpired(asset, certificateDate),
                    relationships.getOrDefault(asset.getId(), List.of()),
                    "NOT_APPLICABLE",
                    null,
                    null
            ));
        }
    }

    @Transactional(readOnly = true)
    public List<ApplicationRiskResponse> getApplicationRisk(Tenant tenant) {
        List<Asset> assets = assetRepository.findByTenant(tenant).stream()
                .filter(a -> a.getType() == AssetType.APPLICATION && a.getState() == AssetState.ACTIVE)
                .toList();
        if (assets.isEmpty()) {
            return List.of();
        }
        List<UUID> assetIds = assets.stream().map(Asset::getId).toList();

        List<BomIngestionRecord> activeBoms = bomRecordRepository
                .findByTenant_IdAndStatus(tenant.getId(), BomStatus.ACTIVE)
                .stream()
                .filter(b -> b.getAssetId() != null && assetIds.contains(b.getAssetId()))
                .toList();
        Map<UUID, List<String>> bomTypesByAsset = activeBoms.stream()
                .collect(Collectors.groupingBy(
                        BomIngestionRecord::getAssetId,
                        Collectors.mapping(
                                b -> b.getBomType() != null ? b.getBomType().name() : "UNKNOWN",
                                Collectors.toList()
                        )
                ));
        Map<UUID, Instant> lastIngestedByAsset = activeBoms.stream()
                .collect(Collectors.toMap(
                        BomIngestionRecord::getAssetId,
                        BomIngestionRecord::getIngestedAt,
                        (a, b) -> a.isAfter(b) ? a : b
                ));

        List<InventoryComponent> allComponents = inventoryComponentRepository.findByAsset_IdIn(assetIds).stream()
                .filter(c -> c.getBomEvidenceState()!=com.prototype.vulnwatch.domain.BomEvidenceState.WITHDRAWN).toList();
        allComponents = currentClaims(allComponents);
        Map<UUID, Long> totalByAsset = allComponents.stream()
                .filter(c -> c.getComponentStatus() == InventoryComponentStatus.ACTIVE)
                .collect(Collectors.groupingBy(c -> c.getAsset().getId(), Collectors.counting()));
        // Count the same document-only entries that the dependency list preserves:
        // declarations and packages that did not resolve to an inventory component.
        Map<UUID,UUID> bomToApplication=activeBoms.stream().collect(Collectors.toMap(BomIngestionRecord::getId,BomIngestionRecord::getAssetId));
        List<com.prototype.vulnwatch.domain.BomComponent> documentOnlyComponents = List.of();
        if(!bomToApplication.isEmpty()) {
            var inventoryIds=allComponents.stream().filter(c -> c.getComponentStatus()==InventoryComponentStatus.ACTIVE).map(InventoryComponent::getId).toList();
            Set<UUID> represented=representedBomEntries(tenant,bomToApplication.keySet(),inventoryIds);
            documentOnlyComponents = bomComponentRepository.findByBomIdInAndActiveTrue(bomToApplication.keySet()).stream()
                    .filter(c -> !represented.contains(c.getId())).toList();
            documentOnlyComponents.forEach(c -> totalByAsset.merge(bomToApplication.get(c.getBomId()),1L,Long::sum));
        }
        // Cryptographic assets are stored separately from software inventory. Only
        // count assets belonging to this tenant's active CBOM documents.
        Map<UUID, UUID> cryptoBomToAsset = activeBoms.stream()
                .filter(b -> b.getBomType() == BomType.CBOM)
                .collect(Collectors.toMap(BomIngestionRecord::getId, BomIngestionRecord::getAssetId));
        var cryptoAssets = cryptoBomToAsset.isEmpty() ? java.util.List.<com.prototype.vulnwatch.domain.CbomComponent>of()
                : cbomComponentRepository.findByTenant_IdAndSourceBom_IdInAndActiveTrue(tenant.getId(),cryptoBomToAsset.keySet());
        var certificateDate = java.time.LocalDate.now(java.time.ZoneOffset.UTC);
        Map<UUID,Long> expiredCertificatesByAsset = cryptoAssets.stream()
                .filter(c -> com.prototype.vulnwatch.service.cbom.CbomCertificateLifecycle.isExpired(c, certificateDate))
                .collect(Collectors.groupingBy(c -> cryptoBomToAsset.get(c.getSourceBom().getId()), Collectors.counting()));
        Map<UUID,Long> cryptoCountByAsset = new HashMap<>();
        Map<UUID,Integer> cryptoFindingsByAsset = new HashMap<>();
        Map<UUID,Double> cryptoRiskByAsset = new HashMap<>();
        var cryptoFindings = cryptoAssets.isEmpty() ? java.util.List.<com.prototype.vulnwatch.domain.CbomRiskFinding>of()
                : cbomRiskFindingRepository.findByTenant_IdAndComponent_IdIn(tenant.getId(),cryptoAssets.stream().map(com.prototype.vulnwatch.domain.CbomComponent::getId).toList());
        var openCrypto = cryptoFindings.stream().filter(f -> f.getStatus()==com.prototype.vulnwatch.domain.CbomFindingStatus.OPEN
                && f.getEvidenceState()!=com.prototype.vulnwatch.domain.BomEvidenceState.WITHDRAWN)
                .collect(Collectors.groupingBy(f -> f.getComponent().getId()));
        for(var c:cryptoAssets) {
            UUID application=cryptoBomToAsset.get(c.getSourceBom().getId());
            totalByAsset.merge(application,1L,Long::sum);cryptoCountByAsset.merge(application,1L,Long::sum);
            var findings=openCrypto.getOrDefault(c.getId(),List.of());
            cryptoFindingsByAsset.merge(application,findings.size(),Integer::sum);
            if(!findings.isEmpty()) cryptoRiskByAsset.merge(application,cryptoScorer.scoreComponent(c,findings).doubleValue(),Math::max);
        }
        Map<UUID, Long> eolByAsset = allComponents.stream()
                .filter(c -> c.getComponentStatus() == InventoryComponentStatus.ACTIVE
                        && Boolean.TRUE.equals(c.getIsEol()))
                .collect(Collectors.groupingBy(c -> c.getAsset().getId(), Collectors.counting()));

        List<UUID> allActiveComponentIds = allComponents.stream()
                .filter(c -> c.getComponentStatus() == InventoryComponentStatus.ACTIVE)
                .map(InventoryComponent::getId)
                .toList();
        Map<UUID, UUID> componentToAsset = allComponents.stream()
                .filter(c -> c.getComponentStatus() == InventoryComponentStatus.ACTIVE)
                .collect(Collectors.toMap(InventoryComponent::getId, c -> c.getAsset().getId()));
        Set<UUID> vulnerableComponentIds = new HashSet<>();
        if (!allActiveComponentIds.isEmpty()) {
            componentVulnerabilityStateRepository
                    .findSummariesByTenantIdAndComponentIds(tenant.getId(), allActiveComponentIds)
                    .stream()
                    .filter(s -> s.getApplicabilityState() == ApplicabilityState.APPLICABLE)
                    .forEach(s -> vulnerableComponentIds.add(s.getComponentId()));
        }
        if(!allActiveComponentIds.isEmpty()) {
            findingRepository.findOpenByTenantAndComponentIds(tenant.getId(),allActiveComponentIds)
                    .forEach(f -> { if(f.getComponent()!=null) vulnerableComponentIds.add(f.getComponent().getId()); });
        }
        Map<UUID, Long> vulnerableByAsset = vulnerableComponentIds.stream()
                .filter(componentToAsset::containsKey)
                .collect(Collectors.groupingBy(componentToAsset::get, Collectors.counting()));

        // Match the dependency drill-down: one component, irrespective of how many
        // findings it has. Declared AI resources and evidence gaps alone do not qualify.
        for(var component:cryptoAssets) {
            if(!openCrypto.getOrDefault(component.getId(),List.of()).isEmpty())
                vulnerableByAsset.merge(cryptoBomToAsset.get(component.getSourceBom().getId()),1L,Long::sum);
        }
        var documentFindings = linkedOpenFindings(tenant,documentOnlyComponents.stream().map(com.prototype.vulnwatch.domain.BomComponent::getId).toList());
        for(var component:documentOnlyComponents) {
            if(!documentFindings.getOrDefault(component.getId(),List.of()).isEmpty())
                vulnerableByAsset.merge(bomToApplication.get(component.getBomId()),1L,Long::sum);
        }

        Map<UUID, Long> findingCountByAsset = findingRepository
                .countOpenFindingsByAssetIds(tenant.getId(), assetIds)
                .stream()
                .collect(Collectors.toMap(
                        row -> (UUID) row[0],
                        row -> (Long) row[1]
                ));

        Map<UUID,Map<String,Object>> coverageByAsset=new HashMap<>();
        Map<UUID,Integer> aiCountByAsset=new HashMap<>();
        if(evaluationJdbc!=null) {
            evaluationJdbc.queryForList("select b.asset_id,count(*) as total,count(*) filter(where j.status='SUCCEEDED') as completed,count(*) filter(where j.status in ('QUEUED','RUNNING')) as pending,count(*) filter(where j.status='SUCCEEDED' and j.warnings>0) as gaps from bom_ingestion_records b left join lateral(select status,warnings from bom_evaluation_jobs x where x.bom_id=b.id and x.tenant_id=b.tenant_id order by x.created_at desc,x.id desc limit 1) j on true where b.tenant_id=? and b.status='ACTIVE' group by b.asset_id",tenant.getId())
                .forEach(row -> coverageByAsset.put((UUID)row.get("asset_id"),row));
            evaluationJdbc.queryForList("select b.asset_id,count(*) as resources from ai_bom_declared_resources r join bom_ingestion_records b on b.id=r.bom_id and b.tenant_id=r.tenant_id where b.tenant_id=? and b.status='ACTIVE' group by b.asset_id",tenant.getId())
                .forEach(row -> aiCountByAsset.put((UUID)row.get("asset_id"),((Number)row.get("resources")).intValue()));
        }
        Map<UUID,Map<String,Object>> pqcByAsset=new HashMap<>();
        if(evaluationJdbc!=null) {
            evaluationJdbc.queryForList("select asset_id,state,confidence,hndl_exposed,next_deadline from cbom_application_readiness where tenant_id=?",tenant.getId())
                .forEach(row -> pqcByAsset.put((UUID)row.get("asset_id"),row));
        }
        return assets.stream().map(asset -> {
            List<ComponentVulnerabilityStateRepository.HostApplicableCveRow> cves =
                    componentVulnerabilityStateRepository
                            .findHostApplicableCvesByTenantIdAndAssetId(tenant.getId(), asset.getId());
            Map<UUID, String> severityByVulnId = cves.stream().filter(c -> componentToAsset.containsKey(c.getComponentId()))
                    .collect(Collectors.toMap(
                            ComponentVulnerabilityStateRepository.HostApplicableCveRow::getVulnerabilityId,
                            c -> c.getSeverity() != null ? c.getSeverity() : "UNKNOWN",
                            (a, b) -> a
                    ));
            int critical = (int) severityByVulnId.values().stream().filter("CRITICAL"::equals).count();
            int high = (int) severityByVulnId.values().stream().filter("HIGH"::equals).count();
            int medium = (int) severityByVulnId.values().stream().filter("MEDIUM"::equals).count();
            int low = (int) severityByVulnId.values().stream()
                    .filter(s -> "LOW".equals(s) || "NONE".equals(s)).count();
            int total = severityByVulnId.size();
            double riskScore = Math.max(computeApplicationRiskScore(critical, high, medium, low),cryptoRiskByAsset.getOrDefault(asset.getId(),0.0)*cryptoRiskWeight);
            String evaluationStatus="NOT_EVALUATED";
            var coverage=coverageByAsset.get(asset.getId());
            if(coverage!=null) {
                long expected=((Number)coverage.get("total")).longValue(), completed=((Number)coverage.get("completed")).longValue();
                evaluationStatus=((Number)coverage.get("pending")).longValue()>0?"IN_PROGRESS":expected>0 && completed==expected?(((Number)coverage.get("gaps")).longValue()>0?"EVALUATED_WITH_GAPS":"EVALUATED"):completed>0?"PARTIAL":"NOT_EVALUATED";
            }
            int declaredAi=aiCountByAsset.getOrDefault(asset.getId(),0);
            Map<String,Object> pqc=pqcByAsset.get(asset.getId());
            List<String> bomTypes = bomTypesByAsset.getOrDefault(asset.getId(), List.of())
                    .stream().distinct().sorted().toList();
            Instant lastIngested = lastIngestedByAsset.get(asset.getId());
            return new ApplicationRiskResponse(
                    asset.getId().toString(),
                    asset.getName(),
                    asset.getIdentifier(),
                    asset.getBusinessCriticality() != null ? asset.getBusinessCriticality().name() : "MEDIUM",
                    bomTypes,
                    totalByAsset.getOrDefault(asset.getId(), 0L).intValue(),
                    vulnerableByAsset.getOrDefault(asset.getId(), 0L).intValue(),
                    eolByAsset.getOrDefault(asset.getId(), 0L).intValue(),
                    critical, high, medium, low, total,
                    riskScore,
                    toApplicationRiskLevel(riskScore),
                    lastIngested != null ? lastIngested.toString() : null,
                    findingCountByAsset.getOrDefault(asset.getId(), 0L).intValue(),
                    cryptoCountByAsset.getOrDefault(asset.getId(),0L).intValue(),declaredAi,
                    cryptoFindingsByAsset.getOrDefault(asset.getId(),0),
                    cryptoRiskByAsset.getOrDefault(asset.getId(),0.0),evaluationStatus,
                    pqc==null?null:(String)pqc.get("state"),
                    pqc==null?null:((Number)pqc.get("confidence")).intValue(),
                    pqc!=null && Boolean.TRUE.equals(pqc.get("hndl_exposed")),
                    pqc==null||pqc.get("next_deadline")==null?null:pqc.get("next_deadline").toString(),
                    expiredCertificatesByAsset.getOrDefault(asset.getId(),0L).intValue()
            );
        })
        .sorted(Comparator.comparingDouble(ApplicationRiskResponse::riskScore).reversed())
        .toList();
    }

    @Transactional(readOnly = true)
    public List<ApplicationCveResponse> getApplicationCves(Tenant tenant, UUID assetId) {
        // Applicability is evaluated on the active inventory component. Do not apply the
        // source-contribution reconciliation filter here: the application-risk summary and
        // this detail endpoint must expose the same applicable SBOM CVEs, even when a source
        // mapping is being repaired or a legacy contribution is no longer current.
        return componentVulnerabilityStateRepository
                .findHostApplicableCvesByTenantIdAndAssetId(tenant.getId(), assetId)
                .stream()
                .map(r -> new ApplicationCveResponse(
                        r.getVulnerabilityId().toString(),
                        r.getComponentId().toString(),
                        r.getExternalId(),
                        r.getSeverity(),
                        r.getCvssScore(),
                        r.getEpssScore(),
                        r.getPackageName(),
                        r.getVersion(),
                        r.getLastEvaluatedAt() != null ? r.getLastEvaluatedAt().toString() : null
                ))
                .toList();
    }

    @Transactional(readOnly = true)
    public BomComponentDetailResponse getComponentDetail(Tenant tenant, UUID componentId) {
        var bomComponent = bomComponentRepository.findById(componentId)
                .filter(component -> component.isActive()
                        && component.getTenant().getId().equals(tenant.getId()));
        if (bomComponent.isPresent()) {
            return toBomComponentDetail(tenant, bomComponent.get());
        }

        InventoryComponent component = inventoryComponentRepository.findById(componentId)
                .filter(c -> c.getTenant().getId().equals(tenant.getId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Component not found"));

        List<BomIngestionRecord> assetBoms = bomRecordRepository
                .findByTenant_IdAndStatus(tenant.getId(), BomStatus.ACTIVE)
                .stream()
                .filter(b -> b.getAssetId() != null && b.getAssetId().equals(component.getAsset().getId()))
                .toList();
        List<String> bomTypes = assetBoms.stream()
                .map(b -> b.getBomType() != null ? b.getBomType().name() : "UNKNOWN")
                .distinct().sorted().toList();

        List<ComponentVulnerabilityState> states = componentVulnerabilityStateRepository
                .findWithVulnerabilityByTenantIdAndComponentIds(tenant.getId(), List.of(componentId));

        List<ComponentVulnerabilityState> applicable = states.stream()
                .filter(s -> s.getApplicabilityState() == ApplicabilityState.APPLICABLE)
                .toList();
        int critical = (int) applicable.stream().filter(s -> "CRITICAL".equals(s.getVulnerability().getSeverity())).count();
        int high    = (int) applicable.stream().filter(s -> "HIGH".equals(s.getVulnerability().getSeverity())).count();
        int medium  = (int) applicable.stream().filter(s -> "MEDIUM".equals(s.getVulnerability().getSeverity())).count();
        int low     = (int) applicable.stream().filter(s -> "LOW".equals(s.getVulnerability().getSeverity())).count();
        double riskScore = computeApplicationRiskScore(critical, high, medium, low);

        String correlationState = BomCorrelationStatus.resolve(states.stream().map(ComponentVulnerabilityState::getApplicabilityState).toList(),completedSoftwareEvaluations(tenant).get(componentId),component.getPurl());

        List<BomComponentCveSummary> cves = applicable.stream()
                .sorted(Comparator.comparing(s -> s.getVulnerability().getSeverity() != null ? s.getVulnerability().getSeverity() : ""))
                .map(s -> new BomComponentCveSummary(
                        s.getVulnerability().getId().toString(),
                        s.getVulnerability().getExternalId(),
                        s.getVulnerability().getSeverity(),
                        s.getVulnerability().getTitle(),
                        s.getApplicabilityState().name(),
                        s.getVulnerability().getEpssScore(),
                        s.getVulnerability().getCvssScore()
                ))
                .toList();

        List<EolReleaseSummary> eolReleases = List.of();
        if (component.getEolSlug() != null && !component.getEolSlug().isBlank()) {
            eolReleases = eolReleaseRepository.findByProductSlug(component.getEolSlug()).stream()
                    .sorted(Comparator.comparing(EolRelease::getReleaseDate, Comparator.nullsLast(Comparator.reverseOrder())))
                    .map(r -> new EolReleaseSummary(
                            r.getCycle(),
                            r.getReleaseDate() != null ? r.getReleaseDate().toString() : null,
                            r.getEolDate() != null ? r.getEolDate().toString() : null,
                            r.getSupportEndDate() != null ? r.getSupportEndDate().toString() : null,
                            r.getLatestVersion(),
                            r.getLatestReleaseDate() != null ? r.getLatestReleaseDate().toString() : null,
                            r.isEol(),
                            r.isLts()
                    ))
                    .toList();
        }

        Asset asset = component.getAsset();
        return new BomComponentDetailResponse(
                component.getId().toString(),
                component.getPackageName(),
                component.getPackageGroup(),
                component.getVersion(),
                component.getPurl(),
                component.getEcosystem(),
                component.getLicense(),
                component.getScope(),
                component.getNormalizedName(),
                component.getEolSlug(),
                component.getEolCycle(),
                Boolean.TRUE.equals(component.getIsEol()),
                component.getEolDate() != null ? component.getEolDate().toString() : null,
                component.getEolSupportEndDate() != null ? component.getEolSupportEndDate().toString() : null,
                component.getSupportPhase(),
                component.getEolCheckedAt() != null ? component.getEolCheckedAt().toString() : null,
                component.getIngestedAt().toString(),
                component.getLastObservedAt().toString(),
                asset.getId().toString(),
                asset.getName(),
                asset.getIdentifier(),
                asset.getType() != null ? asset.getType().name() : null,
                bomTypes,
                correlationState,
                toApplicationRiskLevel(riskScore),
                critical, high, medium, low, applicable.size(),
                cves,
                eolReleases
        );
    }

    private BomComponentDetailResponse toBomComponentDetail(
            Tenant tenant,
            com.prototype.vulnwatch.domain.BomComponent component
    ) {
        BomIngestionRecord record = bomRecordRepository.findById(component.getBomId())
                .filter(bom -> bom.getTenant().getId().equals(tenant.getId())
                        && bom.getStatus() == BomStatus.ACTIVE)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Active BOM record not found"));
        Asset asset = record.getAssetId() == null
                ? null
                : assetRepository.findById(record.getAssetId()).orElse(null);
        // The document ID and inventory ID are separate identities. Follow only a
        // persisted standing claim, never an unscoped name/PURL guess across assets.
        var inventoryIds=contributions.findByBomId(component.getBomId()).stream()
                .filter(claim -> tenant.getId().equals(claim.getTenantId())
                        && (component.getId().equals(claim.getBomComponentId())
                            || (component.getPurl()!=null && !component.getPurl().isBlank()
                                && component.getPurl().trim().toLowerCase(java.util.Locale.ROOT).equals(claim.getResolvedIdentityKey())))
                        && claim.getContributionState()==com.prototype.vulnwatch.domain.BomContributionState.SUPPORTED)
                .map(com.prototype.vulnwatch.domain.BomComponentContribution::getInventoryComponentId).distinct().toList();
        if(inventoryIds.size()==1 && !component.getId().equals(inventoryIds.get(0))) {
            var observed=inventoryComponentRepository.findById(inventoryIds.get(0))
                    .filter(value -> value.getTenant().getId().equals(tenant.getId())
                            && value.getComponentStatus()==InventoryComponentStatus.ACTIVE
                            && value.getAsset().getId().equals(record.getAssetId())
                            && java.util.Objects.equals(value.getVersion(),component.getVersion()));
            if(observed.isPresent()) {
                var evaluated=getComponentDetail(tenant,observed.get().getId());
                return new BomComponentDetailResponse(component.getId().toString(),component.getName(),component.getGroupName(),
                        component.getVersion(),component.getPurl(),ecosystemFor(component),component.getLicense(),component.getScope(),
                        evaluated.normalizedName(),evaluated.eolSlug(),evaluated.eolCycle(),evaluated.isEol(),evaluated.eolDate(),
                        evaluated.eolSupportEndDate(),evaluated.supportPhase(),evaluated.eolCheckedAt(),
                        record.getIngestedAt().toString(),evaluated.lastObservedAt(),evaluated.assetId(),evaluated.assetName(),
                        evaluated.assetIdentifier(),evaluated.assetType(),List.of(record.getBomType()!=null?record.getBomType().name():"UNKNOWN"),
                        evaluated.correlationState(),evaluated.riskLevel(),evaluated.criticalCveCount(),evaluated.highCveCount(),
                        evaluated.mediumCveCount(),evaluated.lowCveCount(),evaluated.totalCveCount(),evaluated.cves(),evaluated.eolReleases());
            }
        }
        List<com.prototype.vulnwatch.domain.BomComponentVulnerabilityLink> links =
                bomComponentVulnerabilityLinkRepository.findByBomComponentId(component.getId());
        List<BomComponentCveSummary> cves = links.stream()
                .map(link -> new BomComponentCveSummary(
                        link.getId().toString(),
                        link.getVulnerabilityKey(),
                        null,
                        "BOM-declared vulnerability link",
                        "DOCUMENT_LINK",
                        null,
                        null
                ))
                .toList();
        String bomType = record.getBomType() != null ? record.getBomType().name() : "UNKNOWN";
        String timestamp = record.getIngestedAt().toString();
        int vulnerabilityCount = links.size();

        return new BomComponentDetailResponse(
                component.getId().toString(),
                component.getName(),
                component.getGroupName(),
                component.getVersion(),
                component.getPurl(),
                ecosystemFor(component),
                component.getLicense(),
                component.getScope(),
                component.getName().toLowerCase(),
                null,
                null,
                false,
                null,
                null,
                null,
                null,
                timestamp,
                timestamp,
                asset != null ? asset.getId().toString() : null,
                asset != null ? asset.getName() : "Unassigned",
                asset != null ? asset.getIdentifier() : null,
                asset != null && asset.getType() != null ? asset.getType().name() : null,
                List.of(bomType),
                vulnerabilityCount > 0 ? "DOCUMENT_LINK" : "NOT_EVALUATED",
                vulnerabilityCount > 0 ? "UNKNOWN" : "NONE",
                0,
                0,
                0,
                0,
                vulnerabilityCount,
                cves,
                List.of()
        );
    }

    /** A discovered ingestion workflow is processing evidence, never a security finding. */
    Map<UUID, List<com.prototype.vulnwatch.domain.Finding>> linkedOpenFindings(
            Tenant tenant, Collection<UUID> componentIds) {
        if (componentIds.isEmpty()) return Map.of();
        var workflows = bomComponentWorkflowRepository.findByBomComponentIdIn(componentIds);
        var findingIds = workflows.stream().map(com.prototype.vulnwatch.domain.BomComponentWorkflow::getFindingId)
                .filter(java.util.Objects::nonNull).distinct().toList();
        if (findingIds.isEmpty()) return Map.of();
        var findings = findingRepository.findAllById(findingIds).stream()
                .filter(f -> f.getTenant().getId().equals(tenant.getId())
                        && f.getStatus() == com.prototype.vulnwatch.domain.FindingStatus.OPEN)
                .collect(Collectors.toMap(com.prototype.vulnwatch.domain.Finding::getId, Function.identity()));
        Map<UUID, List<com.prototype.vulnwatch.domain.Finding>> result = new HashMap<>();
        workflows.forEach(w -> {
            var finding = findings.get(w.getFindingId());
            if (finding != null) {
                var values = result.computeIfAbsent(w.getBomComponentId(), ignored -> new ArrayList<>());
                if (!values.contains(finding)) values.add(finding);
            }
        });
        return result;
    }

    @Transactional(readOnly = true)
    public List<com.prototype.vulnwatch.domain.Finding> getComponentFindings(Tenant tenant, UUID componentId) {
        // Validate visibility and active BOM status before accessing related records.
        getComponentDetail(tenant, componentId);
        if (bomComponentRepository.findById(componentId).isPresent()) {
            return linkedOpenFindings(tenant, List.of(componentId)).getOrDefault(componentId, List.of());
        }
        var result = new java.util.LinkedHashMap<UUID,com.prototype.vulnwatch.domain.Finding>();
        findingRepository.findOpenByTenantAndComponentIds(tenant.getId(), List.of(componentId)).stream().filter(f -> f.getIntelligenceMergedIntoId()==null).forEach(f -> result.put(f.getId(),f));
        findingRepository.findGroupedByComponents(tenant.getId(),List.of(componentId)).forEach(f -> result.put(f.getId(),f));
        return List.copyOf(result.values());
    }

    public record CorrelationExplanation(String advisory,String state,String reason,String detail,
            String matchedBy,String source,Double confidence,Instant evaluatedAt) { }

    @Transactional(readOnly=true)
    public List<CorrelationExplanation> correlationExplanations(Tenant tenant,UUID componentId) {
        getComponentDetail(tenant,componentId);
        if(bomComponentRepository.findById(componentId).isPresent()) {
            return bomComponentVulnerabilityLinkRepository.findByBomComponentId(componentId).stream()
                    .map(l -> new CorrelationExplanation(l.getVulnerabilityKey(),"DOCUMENT_LINK",
                            "BOM_EVIDENCE","Document vulnerability link; inventory applicability must be evaluated separately.",
                            null,null,null,null)).toList();
        }
        return componentVulnerabilityStateRepository.findWithVulnerabilityByTenantIdAndComponentIds(tenant.getId(),List.of(componentId)).stream()
                .map(v -> new CorrelationExplanation(v.getVulnerability().getExternalId(),v.getApplicabilityState().name(),
                        v.getApplicabilityReason(),v.getApplicabilityReasonDetail(),v.getMatchedBy(),
                        v.getSelectedTargetSource(),v.getConfidenceScore(),v.getLastEvaluatedAt())).toList();
    }

    private String ecosystemFor(com.prototype.vulnwatch.domain.BomComponent component) {
        String purl = component.getPurl();
        if (purl != null && purl.startsWith("pkg:")) {
            int separator = purl.indexOf('/', 4);
            String type = separator > 4 ? purl.substring(4, separator) : purl.substring(4);
            return switch (type.toLowerCase()) {
                case "pypi" -> "PYPI";
                case "golang" -> "GO";
                default -> type.toUpperCase();
            };
        }
        return switch (component.getCategory()) {
            case AI_MODEL -> "AI/ML";
            case CRYPTOGRAPHIC -> "CRYPTO";
            default -> component.getComponentType() != null
                    ? component.getComponentType().toUpperCase()
                    : "GENERIC";
        };
    }

    /** All current, supported memberships; source scheduling holds do not withdraw accepted evidence. */
    private Map<UUID, List<String>> activeComponentBomTypes(Tenant tenant) {
        Map<UUID, java.util.SortedSet<String>> types = new HashMap<>();
        evaluationJdbc.query("""
                with active_membership_boms as (
                    select b.* from bom_ingestion_records b
                    left join bom_sources source on source.id=b.source_id and source.tenant_id=b.tenant_id
                        and source.asset_id=b.asset_id
                    where b.tenant_id=? and b.status='ACTIVE'
                        and (b.source_id is null or source.current_bom_id=b.id)
                )
                select distinct inventory.id, coalesce(b.bom_type,'UNKNOWN') as bom_type
                from active_membership_boms b
                join bom_component_contributions claim on claim.bom_id=b.id and claim.tenant_id=b.tenant_id
                    and claim.source_id=b.source_id and claim.contribution_state='SUPPORTED'
                join inventory_components inventory on inventory.id=claim.inventory_component_id
                    and inventory.tenant_id=b.tenant_id and inventory.asset_id=b.asset_id
                    and inventory.component_status='ACTIVE'
                union
                select distinct inventory.id, coalesce(b.bom_type,'UNKNOWN') as bom_type
                from active_membership_boms b
                join inventory_components inventory on inventory.sbom_upload_id=b.sbom_upload_id
                    and inventory.tenant_id=b.tenant_id and inventory.asset_id=b.asset_id
                    and inventory.component_status='ACTIVE'
                where not exists (select 1 from bom_component_contributions tracked
                    where tracked.tenant_id=inventory.tenant_id and tracked.inventory_component_id=inventory.id)
                """, rs -> {
            types.computeIfAbsent(rs.getObject("id", UUID.class), ignored -> new java.util.TreeSet<>()).add(rs.getString("bom_type"));
        }, tenant.getId());
        Map<UUID, List<String>> result = new HashMap<>();
        types.forEach((id, values) -> result.put(id, List.copyOf(values)));
        return result;
    }

    private Set<UUID> representedBomEntries(Tenant tenant,java.util.Collection<UUID> bomIds,java.util.Collection<UUID> inventoryIds) {
        if(bomIds.isEmpty()) return Set.of();
        Set<UUID> representedInventory=new HashSet<>(inventoryIds);
        var standing=contributions.findByBomIdIn(bomIds).stream()
                .filter(c -> tenant.getId().equals(c.getTenantId())
                        && c.getContributionState()==com.prototype.vulnwatch.domain.BomContributionState.SUPPORTED
                        && representedInventory.contains(c.getInventoryComponentId()))
                .toList();
        Set<UUID> result=standing.stream().map(com.prototype.vulnwatch.domain.BomComponentContribution::getBomComponentId)
                .filter(java.util.Objects::nonNull).collect(Collectors.toSet());
        // Multiple declared occurrences can share one inventory identity in the same
        // document. The persisted source claim covers each exact identity occurrence.
        Set<String> sourceKeys=standing.stream().filter(c -> c.getResolvedIdentityKey()!=null)
                .map(c -> c.getBomId()+"|"+c.getResolvedIdentityKey()).collect(Collectors.toSet());
        bomComponentRepository.findByBomIdInAndActiveTrue(bomIds).stream()
                .filter(c -> c.getPurl()!=null && !c.getPurl().isBlank()
                    && sourceKeys.contains(c.getBomId()+"|"+c.getPurl().trim().toLowerCase(java.util.Locale.ROOT)))
                .map(com.prototype.vulnwatch.domain.BomComponent::getId).forEach(result::add);
        return result;
    }

    private List<InventoryComponent> currentClaims(List<InventoryComponent> components) {
        if(components.isEmpty()) return components;
        var claims=contributions.findByInventoryComponentIdIn(components.stream().map(InventoryComponent::getId).toList());
        Set<UUID> tracked=claims.stream().map(com.prototype.vulnwatch.domain.BomComponentContribution::getInventoryComponentId).collect(Collectors.toSet());
        Set<UUID> supported=claims.stream().filter(c -> c.getContributionState()==com.prototype.vulnwatch.domain.BomContributionState.SUPPORTED)
                .map(com.prototype.vulnwatch.domain.BomComponentContribution::getInventoryComponentId).collect(Collectors.toSet());
        // Withdrawn source evidence is retained as history and does not assert absence.
        return components.stream().filter(c -> !tracked.contains(c.getId()) || supported.contains(c.getId())).toList();
    }

    /** Supported means the version is in a tracked release that has not ended, with or without an announced end date. */
    static String eolStatus(InventoryComponent component) {
        if (Boolean.TRUE.equals(component.getIsEol())) {
            return "EOL";
        }
        return Boolean.FALSE.equals(component.getIsEol()) && component.getEolSlug() != null && component.getEolCycle() != null
                ? "SUPPORTED" : "UNKNOWN";
    }

    private static BomComponentSummaryResponse.EolSource eolSource(InventoryComponent component) {
        return "UNKNOWN".equals(eolStatus(component)) || component.getEolSlug() == null ? null
                : new BomComponentSummaryResponse.EolSource(component.getEolSlug(), component.getEolCycle(),
                        component.getEolCheckedAt() == null ? null : component.getEolCheckedAt().toString());
    }

    private double computeApplicationRiskScore(int critical, int high, int medium, int low) {
        int total = critical + high + medium + low;
        if (total == 0) {
            return 0.0;
        }
        double weighted = critical * 10.0 + high * 7.0 + medium * 4.0 + low * 1.0;
        return Math.min(10.0, weighted / total);
    }

    private String toApplicationRiskLevel(double score) {
        if (score >= 9.0) return "CRITICAL";
        if (score >= 7.0) return "HIGH";
        if (score >= 4.0) return "MEDIUM";
        if (score > 0.0) return "LOW";
        return "NONE";
    }

    private String resolvedFindingSeverity(com.prototype.vulnwatch.domain.Finding finding) {
        if (finding.getSeverityOverride() != null && !finding.getSeverityOverride().isBlank()) {
            return finding.getSeverityOverride().toUpperCase(java.util.Locale.ROOT);
        }
        if (finding.getVulnerability() != null && finding.getVulnerability().getSeverity() != null) {
            return finding.getVulnerability().getSeverity().toUpperCase(java.util.Locale.ROOT);
        }
        return finding.getRiskScore() >= 9 ? "CRITICAL" : finding.getRiskScore() >= 7 ? "HIGH" : "OTHER";
    }

    /** A CBOM's components are its cbom_components assets; every other type uses bom_components. */
    private int componentCountFor(BomIngestionRecord record, int bomComponentCount) {
        if (record.getBomType() != BomType.CBOM) {
            return bomComponentCount;
        }
        return (int) cbomComponentRepository.countByTenant_IdAndSourceBom_IdAndActiveTrue(
                record.getTenant().getId(), record.getId());
    }

    private BomInventoryItemResponse toInventoryItem(BomIngestionRecord r) {
        long evidenceCount = bomComponentEvidenceRepository.countByBomId(r.getId());
        long vulnerabilityLinkCount = bomComponentVulnerabilityLinkRepository.countByBomId(r.getId());
        Set<UUID> linkedComponentIds = bomComponentVulnerabilityLinkRepository.findByBomIdIn(List.of(r.getId())).stream()
                .map(com.prototype.vulnwatch.domain.BomComponentVulnerabilityLink::getBomComponentId)
                .collect(Collectors.toSet());
        List<com.prototype.vulnwatch.domain.BomComponent> activeComponents =
                bomComponentRepository.findByBomIdAndActiveTrue(r.getId());
        long correlatedComponentCount = activeComponents.stream()
                .filter(component -> linkedComponentIds.contains(component.getId()))
                .count();
        BomInspectionResponse inspection = sbomParserService.inspectResolved(
                r.getFormat() != null ? r.getFormat().name() : null,
                r.getFormatVersion(),
                r.getSpecFamily() != null ? r.getSpecFamily().name() : null,
                r.getDocumentFormat() != null ? r.getDocumentFormat().name() : null
        );
        return new BomInventoryItemResponse(
                r.getId(),
                r.getAssetId(),
                r.getBomType() != null ? r.getBomType().name() : null,
                r.getFormat() != null ? r.getFormat().name() : null,
                r.getFormatVersion(),
                r.getSpecFamily() != null ? r.getSpecFamily().name() : null,
                r.getDocumentFormat() != null ? r.getDocumentFormat().name() : null,
                r.getSerialNumber(),
                r.getSupplier(),
                r.getSourceMethod(),
                r.getSourceType() != null ? r.getSourceType().name() : null,
                r.getSourceSystem(),
                r.getSourceUrl(),
                inspection.supportLevel(),
                inspection.supported(),
                componentCountFor(r, activeComponents.size()),
                evidenceCount,
                vulnerabilityLinkCount,
                correlatedComponentCount,
                r.getStatus().name(),
                r.getIngestedAt(),
                r.getIngestedBy(),
                r.getSourceLabel(),
                r.getSourceReference()
        );
    }

    private BomComponentResponse toComponentResponse(
            com.prototype.vulnwatch.domain.BomComponent c,
            Map<UUID, Integer> vulnerabilityCountByComponent,
            Map<UUID, Integer> evidenceCountByComponent,
            Map<UUID, String> workflowStatusByComponent
    ) {
        return new BomComponentResponse(
                c.getId(),
                c.getName(),
                c.getVersion(),
                c.getPurl(),
                c.getCpe(),
                c.getLicense(),
                c.getSupplier(),
                c.getComponentType(),
                c.getCategory() != null ? c.getCategory().name() : null,
                workflowStatusByComponent.getOrDefault(c.getId(), c.getWorkflowStatus().name()),
                vulnerabilityCountByComponent.getOrDefault(c.getId(), 0),
                evidenceCountByComponent.getOrDefault(c.getId(), 0),
                c.isActive()
        );
    }

    private <T> Map<UUID, Integer> toCountMap(Collection<T> rows, Function<T, UUID> idExtractor) {
        return rows.stream().collect(Collectors.toMap(
                idExtractor,
                row -> 1,
                Integer::sum
        ));
    }

    private List<BomDashboardBreakdownItemResponse> toBreakdown(Map<String, Long> counts) {
        return counts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .map(entry -> new BomDashboardBreakdownItemResponse(entry.getKey(), entry.getKey().replace('_', ' '), entry.getValue()))
                .toList();
    }

    private BomLineageItemResponse toLineageItem(BomIngestionRecord record) {
        return new BomLineageItemResponse(
                record.getId(),
                record.getPreviousBomId(),
                record.getSupersededBy(),
                record.getBomType() != null ? record.getBomType().name() : null,
                record.getStatus() != null ? record.getStatus().name() : null,
                record.getFormat() != null ? record.getFormat().name() : null,
                record.getFormatVersion(),
                record.getSpecFamily() != null ? record.getSpecFamily().name() : null,
                record.getDocumentFormat() != null ? record.getDocumentFormat().name() : null,
                record.getSourceType() != null ? record.getSourceType().name() : null,
                record.getSourceSystem(),
                record.getSourceReference(),
                record.getChecksumSha256(),
                record.getComponentCount(),
                record.getIngestedAt()
        );
    }

    private String coalesce(String left, String right) {
        return left != null && !left.isBlank() ? left : right;
    }
}
