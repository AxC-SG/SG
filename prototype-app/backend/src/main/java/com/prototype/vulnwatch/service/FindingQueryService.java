package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.service.cbom.CbomFindingMirrorService;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.domain.FindingDecisionState;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.dto.AffectedAiResourceSummary;
import com.prototype.vulnwatch.dto.FindingsFilter;
import com.prototype.vulnwatch.dto.FindingFilterValuesResponse;
import com.prototype.vulnwatch.dto.FindingPageResponse;
import com.prototype.vulnwatch.dto.FindingResponse;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;

@Service
public class FindingQueryService {

    private final FindingRepository findingRepository;
    private final ObjectMapper objectMapper;
    private final FindingsScoreService findingsScoreService;
    private final RiskPolicyService riskPolicyService;
    private final TenantSchemaExecutionService tenantSchemaExecutionService;
    private final FindingListProjectionService findingListProjectionService;
    private final AiBomAffectedResourceSummaryService affectedResourceSummaryService;

    public FindingQueryService(
            FindingRepository findingRepository,
            ObjectMapper objectMapper,
            FindingsScoreService findingsScoreService,
            RiskPolicyService riskPolicyService,
            TenantSchemaExecutionService tenantSchemaExecutionService,
            FindingListProjectionService findingListProjectionService,
            AiBomAffectedResourceSummaryService affectedResourceSummaryService
    ) {
        this.findingRepository = findingRepository;
        this.objectMapper = objectMapper;
        this.findingsScoreService = findingsScoreService;
        this.riskPolicyService = riskPolicyService;
        this.tenantSchemaExecutionService = tenantSchemaExecutionService;
        this.findingListProjectionService = findingListProjectionService;
        this.affectedResourceSummaryService = affectedResourceSummaryService;
    }

    @org.springframework.beans.factory.annotation.Autowired
    private org.springframework.jdbc.core.JdbcTemplate intelligenceJdbc;

    /** Compatibility adapter source (ownership plan §15.3 step 4); absent in narrow unit tests. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private OwnershipReadAdapter ownershipReads;

    /** Resolves assignee display names; absent in narrow unit tests, where names read as null. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.prototype.vulnwatch.service.ownership.OwnershipPrincipalService principals;

    @org.springframework.transaction.annotation.Transactional(readOnly=true)
    public java.util.Optional<FindingResponse> history(Tenant tenant,UUID id) {
        return tenantSchemaExecutionService.run(tenant,() -> {
            intelligenceJdbc.queryForObject("select set_config('app.include_ineligible_intelligence','true',true)",String.class);
            return findingRepository.findById(id).filter(finding -> tenant.getId().equals(finding.getTenant().getId()))
                    .map(finding -> toResponse(finding, null, ownership(tenant, List.of(finding.getId())).get(finding.getId()),
                            assigneeNames(tenant, List.of(finding))));
        });
    }

    public FindingPageResponse listByTenantPage(
            Tenant tenant,
            int page,
            int size,
            FindingsFilter filter
    ) {
        int safePage = Math.max(0, page);
        int safeSize = Math.max(1, Math.min(200, size));
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "updatedAt"));

        Specification<Finding> specification = FindingFilterSpecifications.byFilter(tenant, filter);
        Page<Finding> findings = tenantSchemaExecutionService.run(tenant, () -> findingRepository.findAll(specification, pageable));
        // Affected-resource summaries are loaded once for this already-paginated page, not
        // per finding and never via a join into the specification above.
        List<UUID> pageIds = findings.getContent().stream().map(Finding::getId).toList();
        Map<UUID, List<AffectedAiResourceSummary>> affectedAiResourcesByFindingId =
                affectedResourceSummaryService.summarize(pageIds);
        Map<UUID, OwnershipReadAdapter.Summary> ownershipById = ownership(tenant, pageIds);
        Map<UUID, String> names = assigneeNames(tenant, findings.getContent());
        return new FindingPageResponse(
                findings.getContent().stream()
                        .map(finding -> toResponse(finding, affectedAiResourcesByFindingId.get(finding.getId()),
                                ownershipById.get(finding.getId()), names))
                        .toList(),
                findings.getNumber(),
                findings.getSize(),
                findings.getTotalElements(),
                findings.getTotalPages(),
                null
        );
    }

    public FindingPageResponse listByTenantCursor(
            Tenant tenant,
            String cursor,
            int limit,
            FindingsFilter filter
    ) {
        int safeLimit = Math.max(1, Math.min(200, limit));
        FindingListProjectionService.ProjectionPage projectionPage =
                findingListProjectionService.queryPage(tenant, filter, cursor, safeLimit);
        Map<UUID, Finding> findingsById = tenantSchemaExecutionService.run(tenant, () -> findingRepository.findAllById(projectionPage.findingIds()))
                .stream()
                .collect(Collectors.toMap(Finding::getId, finding -> finding, (left, right) -> left, LinkedHashMap::new));
        // Loaded once for this already-paginated page's ids, same as the offset-page path.
        Map<UUID, List<AffectedAiResourceSummary>> affectedAiResourcesByFindingId =
                affectedResourceSummaryService.summarize(projectionPage.findingIds());
        Map<UUID, OwnershipReadAdapter.Summary> ownershipById = ownership(tenant, projectionPage.findingIds());
        Map<UUID, String> names = assigneeNames(tenant, findingsById.values());
        List<FindingResponse> items = projectionPage.findingIds().stream()
                .map(findingsById::get)
                .filter(Objects::nonNull)
                .map(finding -> toResponse(finding, affectedAiResourcesByFindingId.get(finding.getId()),
                        ownershipById.get(finding.getId()), names))
                .toList();
        int totalPages = projectionPage.totalItems() == 0
                ? 0
                : (int) Math.ceil((double) projectionPage.totalItems() / safeLimit);
        return new FindingPageResponse(
                items,
                0,
                safeLimit,
                projectionPage.totalItems(),
                totalPages,
                projectionPage.nextCursor()
        );
    }

    public List<Finding> listEntitiesByTenantFilter(Tenant tenant, FindingsFilter filter) {
        Specification<Finding> specification = FindingFilterSpecifications.byFilter(tenant, filter);
        return tenantSchemaExecutionService.run(
                tenant,
                () -> findingRepository.findAll(specification, Sort.by(Sort.Direction.DESC, "updatedAt"))
        );
    }

    public List<Finding> listEntitiesByTenantAndIds(Tenant tenant, List<UUID> findingIds) {
        if (findingIds == null || findingIds.isEmpty()) {
            return List.of();
        }
        return tenantSchemaExecutionService.run(tenant, () -> findingRepository.findAllById(findingIds)).stream()
                .filter(finding -> !"AI_RUNTIME".equals(finding.getFindingKind()))
                .toList();
    }

    public List<FindingResponse> listByTenant(Tenant tenant) {
        List<Finding> findings = tenantSchemaExecutionService.run(tenant, () -> findingRepository.findAllByOrderByUpdatedAtDesc()).stream()
                .filter(finding -> !"AI_RUNTIME".equals(finding.getFindingKind()))
                .toList();
        Map<UUID, OwnershipReadAdapter.Summary> ownershipById = ownership(tenant, findings.stream().map(Finding::getId).toList());
        Map<UUID, String> names = assigneeNames(tenant, findings);
        return findings.stream().map(finding -> toResponse(finding, null, ownershipById.get(finding.getId()), names)).toList();
    }

    public FindingFilterValuesResponse listAvailableFilters(Tenant tenant) {
        LinkedHashSet<String> severities = new LinkedHashSet<>();
        tenantSchemaExecutionService.run(tenant, () -> findingRepository.findDistinctSeveritiesByTenant(tenant)).stream()
                .filter(FindingFilterSpecifications::hasText)
                .map(value -> value.trim().toUpperCase(Locale.ROOT))
                .forEach(severities::add);
        severities.addAll(List.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"));

        LinkedHashSet<String> statuses = new LinkedHashSet<>();
        tenantSchemaExecutionService.run(tenant, () -> findingRepository.findDistinctStatusesByTenant(tenant)).stream()
                .filter(Objects::nonNull)
                .map(Enum::name)
                .forEach(statuses::add);
        for (FindingStatus status : FindingStatus.values()) {
            statuses.add(status.name());
        }

        LinkedHashSet<String> decisionStates = new LinkedHashSet<>();
        tenantSchemaExecutionService.run(tenant, () -> findingRepository.findDistinctDecisionStatesByTenant(tenant)).stream()
                .filter(Objects::nonNull)
                .map(Enum::name)
                .forEach(decisionStates::add);
        for (FindingDecisionState decisionState : FindingDecisionState.values()) {
            decisionStates.add(decisionState.name());
        }

        LinkedHashSet<String> matchMethods = new LinkedHashSet<>();
        tenantSchemaExecutionService.run(tenant, () -> findingRepository.findDistinctMatchMethodsByTenant(tenant)).stream()
                .filter(FindingFilterSpecifications::hasText)
                .map(value -> value.trim().toLowerCase(Locale.ROOT))
                .forEach(matchMethods::add);

        LinkedHashSet<String> vexStatuses = new LinkedHashSet<>();
        tenantSchemaExecutionService.run(tenant, () -> findingRepository.findDistinctVexStatusesByTenant(tenant)).stream()
                .filter(FindingFilterSpecifications::hasText)
                .map(value -> value.trim().toUpperCase(Locale.ROOT))
                .forEach(vexStatuses::add);
        vexStatuses.addAll(List.of("AFFECTED", "NOT_AFFECTED", "FIXED", "NO_PATCH", "UNDER_INVESTIGATION", "UNKNOWN"));

        LinkedHashSet<String> vexFreshness = new LinkedHashSet<>();
        tenantSchemaExecutionService.run(tenant, () -> findingRepository.findDistinctVexFreshnessByTenant(tenant)).stream()
                .filter(FindingFilterSpecifications::hasText)
                .map(value -> value.trim().toUpperCase(Locale.ROOT))
                .forEach(vexFreshness::add);
        vexFreshness.addAll(List.of("FRESH", "STALE", "UNKNOWN"));

        LinkedHashSet<String> vexProviders = new LinkedHashSet<>();
        tenantSchemaExecutionService.run(tenant, () -> findingRepository.findDistinctVexProvidersByTenant(tenant)).stream()
                .filter(FindingFilterSpecifications::hasText)
                .map(value -> value.trim().toLowerCase(Locale.ROOT))
                .forEach(vexProviders::add);
        vexProviders.add("unknown");

        return new FindingFilterValuesResponse(
                FindingFilterSpecifications.sortByPreferredOrder(severities, List.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")),
                FindingFilterSpecifications.sortByPreferredOrder(statuses, List.of("OPEN", "RESOLVED", "SUPPRESSED", "AUTO_CLOSED")),
                FindingFilterSpecifications.sortByPreferredOrder(
                        decisionStates,
                        List.of("AFFECTED", "NOT_AFFECTED", "FIXED", "UNDER_INVESTIGATION", "NEEDS_REVIEW")
                ),
                matchMethods.stream().sorted().toList(),
                FindingFilterSpecifications.sortByPreferredOrder(vexStatuses, List.of("AFFECTED", "NOT_AFFECTED", "FIXED", "NO_PATCH", "UNDER_INVESTIGATION", "UNKNOWN")),
                FindingFilterSpecifications.sortByPreferredOrder(vexFreshness, List.of("FRESH", "STALE", "UNKNOWN")),
                vexProviders.stream().sorted().toList()
        );
    }

    public List<FindingResponse> listLatestByTenant(Tenant tenant, int limit) {
        Pageable pageable = PageRequest.of(0, Math.max(1, Math.min(200, limit)), Sort.by(Sort.Direction.DESC, "updatedAt"));
        List<Finding> findings = tenantSchemaExecutionService.run(
                tenant,
                () -> findingRepository.findAllByOrderByUpdatedAtDesc(pageable)
        ).getContent();
        Map<UUID, OwnershipReadAdapter.Summary> ownershipById = ownership(tenant, findings.stream().map(Finding::getId).toList());
        Map<UUID, String> names = assigneeNames(tenant, findings);
        return findings.stream().map(finding -> toResponse(finding, null, ownershipById.get(finding.getId()), names)).toList();
    }

    public long countOpen(Tenant tenant) {
        return tenantSchemaExecutionService.run(tenant, () -> findingRepository.countByStatus(FindingStatus.OPEN));
    }

    public long countCritical(Tenant tenant) {
        return tenantSchemaExecutionService.run(
                tenant,
                () -> findingRepository.countByStatusAndRiskScoreGreaterThanEqual(FindingStatus.OPEN, 9.0)
        );
    }

    /** Single-finding response; reads the finding's ownership through the read adapter. */
    public FindingResponse toResponse(Finding finding) {
        Tenant tenant = finding.getTenant();
        OwnershipReadAdapter.Summary summary = tenant == null || finding.getId() == null ? null
                : ownership(tenant, List.of(finding.getId())).get(finding.getId());
        return toResponse(finding, null, summary, assigneeNames(tenant, List.of(finding)));
    }

    public FindingResponse toResponse(Finding finding, List<AffectedAiResourceSummary> affectedAiResources) {
        Tenant tenant = finding.getTenant();
        OwnershipReadAdapter.Summary summary = tenant == null || finding.getId() == null ? null
                : ownership(tenant, List.of(finding.getId())).get(finding.getId());
        return toResponse(finding, affectedAiResources, summary, assigneeNames(tenant, List.of(finding)));
    }

    /** Display names of the findings' assignees (workspace members), read once per page. */
    private Map<UUID, String> assigneeNames(Tenant tenant, java.util.Collection<Finding> findings) {
        if (principals == null || tenant == null) return Map.of();
        List<UUID> ids = findings.stream().map(Finding::getAssigneePrincipalId).filter(Objects::nonNull).distinct().toList();
        if (ids.isEmpty()) return Map.of();
        return tenantSchemaExecutionService.run(tenant, () -> principals.displayNames(ids));
    }

    /**
     * Batch-reads the ownership envelope for already-paginated finding IDs. Empty when the adapter is absent; chunks at
     * the adapter's bound.
     */
    private Map<UUID, OwnershipReadAdapter.Summary> ownership(Tenant tenant, List<UUID> findingIds) {
        if (ownershipReads == null || findingIds.isEmpty()) return Map.of();
        Map<UUID, OwnershipReadAdapter.Summary> byId = new LinkedHashMap<>();
        for (int from = 0; from < findingIds.size(); from += OwnershipReadAdapter.MAX_IDS) {
            List<UUID> chunk = findingIds.subList(from, Math.min(findingIds.size(), from + OwnershipReadAdapter.MAX_IDS));
            tenantSchemaExecutionService.run(tenant, () -> ownershipReads.forFindings(chunk))
                    .forEach(summary -> byId.put(summary.objectId(), summary));
        }
        return byId;
    }

    private FindingResponse toResponse(Finding finding, List<AffectedAiResourceSummary> affectedAiResources,
                                       OwnershipReadAdapter.Summary ownership, Map<UUID, String> assigneeNames) {
        Vulnerability vulnerability = finding.getVulnerability();
        InventoryComponent component = finding.getComponent();
        Asset asset = finding.getAsset() != null ? finding.getAsset() : component != null ? component.getAsset() : null;
        Map<String, Object> evidencePayload = readEvidencePayload(finding.getEvidence());
        // A crypto finding has no inventory component or CVE; its asset name and rule id stand in.
        boolean crypto = CbomFindingMirrorService.KIND.equals(finding.getFindingKind());

        boolean malicious = MaliciousAdvisories.isMalicious(vulnerability);
        AiSoftwareCatalog.AiSoftwareClass aiClass = AiSoftwareCatalog.classify(component);
        String scoreConfig = riskPolicyService.getFindingsScoreConfig(finding.getTenant());
        Double findingsScore = safeFindingsScore(scoreConfig, finding);

        return new FindingResponse(
                finding.getId(),
                finding.getDisplayId(),
                component != null ? component.getId() : null,
                asset != null ? asset.getName() : null,
                asset != null ? asset.getIdentifier() : null,
                asset != null && asset.getType() != null ? asset.getType().name() : null,
                component != null ? component.getPackageName() : crypto ? traceString(evidencePayload, "assetName") : null,
                component != null ? component.getVersion() : null,
                vulnerability != null ? vulnerability.getExternalId() : crypto ? finding.getPolicyId() : null,
                vulnerability != null && vulnerability.getSource() != null ? vulnerability.getSource().name() : null,
                finding.getCreationSource(),
                // A malicious package is always CRITICAL, whatever the feed or an override says.
                malicious ? "CRITICAL" : finding.getSeverityOverride() != null
                        ? finding.getSeverityOverride()
                        : finding.getIntelligenceSeverity() != null ? finding.getIntelligenceSeverity() : vulnerability != null ? vulnerability.getSeverity() : null,
                finding.getIntelligenceInKev() != null ? finding.getIntelligenceInKev() : vulnerability != null && vulnerability.isInKev(),
                finding.getIntelligenceRevision() > 0 ? finding.getIntelligenceEpss() : vulnerability != null ? vulnerability.getEpssScore() : null,
                finding.getRiskScore(),
                finding.getConfidenceScore(),
                finding.getMatchedBy(),
                finding.getAssigneePrincipalId() == null ? null : assigneeNames.get(finding.getAssigneePrincipalId()),
                finding.getDueAt(),
                finding.getSuppressionReason(),
                finding.getSuppressedUntil(),
                finding.getEvidence(),
                finding.getPrecedenceTrace(),
                finding.getVexStatus(),
                finding.getVexProvider(),
                finding.getVexFreshness(),
                finding.getMatchedVexAssertionId(),
                traceString(evidencePayload, "impactReason"),
                finding.getFirstObservedAt(),
                finding.getLastObservedAt(),
                finding.getDecisionState(),
                finding.getStatus(),
                finding.getUpdatedAt(),
                component != null ? component.getEolSlug() : null,
                component != null ? component.getEolCycle() : null,
                component != null ? component.getEolDate() : null,
                component != null ? component.getIsEol() : null,
                component != null && component.getEolDate() != null
                        ? (int) ChronoUnit.DAYS.between(LocalDate.now(), component.getEolDate())
                        : null,
                finding.getIncidentId(),
                finding.getIncidentStatus(),
                findingsScore,
                finding.getSuppressedByRuleId(),
                finding.getSuppressedByRuleName(),
                finding.getConsecutiveMisses(),
                finding.getAutoCloseEligibleAt(),
                finding.getClosedAt(),
                finding.getClosedBy(),
                finding.getClosedReason(),
                finding.getClosedRuleId(),
                ownershipMap(ownership, asset),
                affectedAiResources == null ? List.of() : affectedAiResources,
                finding.getIntelligenceEligibility(),finding.getIntelligenceReleaseId(),finding.getIntelligenceRevision(),finding.getIntelligenceMergedIntoId(),
                finding.getFindingKind(),
                finding.getWorkflowSubstate(),
                finding.getTargetState(),
                finding.isVerificationRequired(),
                finding.getVerificationStatus(),
                finding.getVerificationEvidence(),
                finding.getVerificationRequestedAt(),
                finding.getVerificationCompletedAt(),
                finding.getVerificationActor(),
                finding.getExceptionType() == null ? null : finding.getExceptionType().name(),
                finding.getAssigneePrincipalId(),
                malicious,
                aiClass == null ? null : aiClass.name());
    }

    /**
     * The finding's owner (displayName, ownerTeam, sourceSystem, supportGroup) from its effective assignment, plus
     * stable-ID keys; no envelope (no adapter, or the row vanished) reads as Unowned. Raw support group stays as
     * observed evidence, never as the owner.
     */
    static Map<String, String> ownershipMap(OwnershipReadAdapter.Summary summary, Asset asset) {
        Map<String, String> map = new LinkedHashMap<>();
        if (summary == null) {
            summary = new OwnershipReadAdapter.Summary(null, null, null, null, "UNOWNED", null, null, null, null, null, null);
        }
        String status = summary.ownershipStatus() == null ? "UNOWNED" : summary.ownershipStatus();
        map.put("displayName", switch (status) {
            case "OWNED" -> summary.ownerTeamName();
            case "CONFLICT" -> "Ownership conflict";
            default -> "Unowned";
        });
        if (summary.ownerTeamName() != null) map.put("ownerTeam", summary.ownerTeamName());
        map.put("ownershipStatus", status);
        putIfPresent(map, "ownerTeamId", summary.ownerTeamId());
        putIfPresent(map, "subjectId", summary.subjectId());
        putIfPresent(map, "originSubjectId", summary.originSubjectId());
        putIfPresent(map, "assignmentId", summary.assignmentId());
        putIfPresent(map, "sourceSystem", summary.sourceKind());
        putIfPresent(map, "updatedAt", summary.resolvedAt());
        putIfPresent(map, "stale", summary.stale());
        putIfPresent(map, "inheritanceDepth", summary.inheritanceDepth());
        if (asset != null && hasText(asset.getSupportGroup())) {
            map.put("supportGroup", asset.getSupportGroup());
            map.put("supportGroupRole", "EVIDENCE");
        }
        return map;
    }

    private static void putIfPresent(Map<String, String> map, String key, Object value) {
        if (value != null) map.put(key, value.toString());
    }

    private Double safeFindingsScore(String scoreConfig, Finding finding) {
        if (finding.getIntelligenceRevision() > 0) return finding.getRiskScore();
        try {
            return findingsScoreService.compute(scoreConfig, finding);
        } catch (RuntimeException ignored) {
            return finding.getRiskScore();
        }
    }

    private Map<String, Object> readEvidencePayload(String evidence) {
        if (!hasText(evidence)) {
            return new LinkedHashMap<>();
        }
        try {
            JsonNode node = objectMapper.readTree(evidence);
            return objectMapper.convertValue(node, new TypeReference<Map<String, Object>>() {
            });
        } catch (Exception ignored) {
            return new LinkedHashMap<>();
        }
    }

    private String traceString(Map<String, Object> trace, String key) {
        if (trace == null || trace.isEmpty() || key == null || key.isBlank()) {
            return null;
        }
        Object value = trace.get(key);
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
