package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.client.EolApiClient;
import com.prototype.vulnwatch.client.EolApiClient.EolCycleData;
import com.prototype.vulnwatch.client.EolApiClient.EolProductSummary;
import com.prototype.vulnwatch.client.EolApiClient.EolReleaseFetchResult;
import com.prototype.vulnwatch.domain.EolProductCatalog;
import com.prototype.vulnwatch.domain.EolRelease;
import com.prototype.vulnwatch.domain.SyncRun;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.SyncTriggerResponse;
import com.prototype.vulnwatch.repo.EolProductCatalogRepository;
import com.prototype.vulnwatch.repo.EolReleaseRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import com.prototype.vulnwatch.repo.SoftwareEolMappingRepository;
import com.prototype.vulnwatch.repo.TenantRepository;
import com.prototype.vulnwatch.util.CpeUtil;
import com.prototype.vulnwatch.util.SoftwareIdentityKey;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Scheduled service that keeps EOL data in sync with endoflife.date.
 *
 * Jobs (all configurable via application.yml):
 *  1. fullCatalogRefresh  — Sunday 2am: batch-upserts all product slugs + CPE/PURL/alias metadata
 *  2. releaseDataRefresh  — Sunday 3am: conditional fetch (If-Modified-Since) per mapped slug
 *  3. resolveInstanceMappings — Sunday 3:30am: maps SoftwareIdentities to EOL slugs (in-memory)
 *  4. denormalizeEolStatus — Sunday 4am: set-based UPDATE with DISTINCT ON; writes latest_supported_version
 */
@Service
public class EolRefreshService {

    private static final Logger LOG = LoggerFactory.getLogger(EolRefreshService.class);

    // Batch size for catalog upserts
    private static final int CATALOG_BATCH_SIZE = 100;

    private static final String CATALOG_UPSERT_SQL = """
            INSERT INTO eol_product_catalog
                (slug, display_name, cpe_vendor, cpe_product, purl_type, purl_namespace,
                 aliases, last_fetched_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, now(), now(), now())
            ON CONFLICT (slug) DO UPDATE SET
                display_name    = COALESCE(EXCLUDED.display_name,    eol_product_catalog.display_name),
                cpe_vendor      = COALESCE(EXCLUDED.cpe_vendor,      eol_product_catalog.cpe_vendor),
                cpe_product     = COALESCE(EXCLUDED.cpe_product,     eol_product_catalog.cpe_product),
                purl_type       = COALESCE(EXCLUDED.purl_type,       eol_product_catalog.purl_type),
                purl_namespace  = COALESCE(EXCLUDED.purl_namespace,  eol_product_catalog.purl_namespace),
                aliases         = EXCLUDED.aliases,
                last_fetched_at = now(),
                updated_at      = now()
            """;

    @Value("${app.eol.enabled:true}")
    private boolean enabled;

    private final EolApiClient eolApiClient;
    private final EolProductCatalogRepository catalogRepository;
    private final EolReleaseRepository releaseRepository;
    private final SoftwareEolMappingRepository mappingRepository;
    private final EolSlugResolverService slugResolverService;
    private final JdbcTemplate jdbcTemplate;
    private final InventoryComponentRepository inventoryComponentRepository;
    private final FindingDeltaQueueService findingDeltaQueueService;
    private final OrgCveRecordService orgCveRecordService;
    private final TenantRepository tenantRepository;
    private final SoftwareIdentitySummaryProjectionService softwareIdentitySummaryProjectionService;
    private final QualityIssueProjectionService qualityIssueProjectionService;
    private final TenantWorkRunner tenantWorkRunner;
    private BackgroundTaskExecutionPolicy backgroundTaskExecutionPolicy = BackgroundTaskExecutionPolicy.allowAll();

    public EolRefreshService(
            EolApiClient eolApiClient,
            EolProductCatalogRepository catalogRepository,
            EolReleaseRepository releaseRepository,
            SoftwareEolMappingRepository mappingRepository,
            EolSlugResolverService slugResolverService,
            JdbcTemplate jdbcTemplate,
            InventoryComponentRepository inventoryComponentRepository,
            FindingDeltaQueueService findingDeltaQueueService,
            OrgCveRecordService orgCveRecordService,
            TenantRepository tenantRepository,
            SoftwareIdentitySummaryProjectionService softwareIdentitySummaryProjectionService,
            QualityIssueProjectionService qualityIssueProjectionService,
            TenantWorkRunner tenantWorkRunner) {
        this.eolApiClient = eolApiClient;
        this.catalogRepository = catalogRepository;
        this.releaseRepository = releaseRepository;
        this.mappingRepository = mappingRepository;
        this.slugResolverService = slugResolverService;
        this.jdbcTemplate = jdbcTemplate;
        this.inventoryComponentRepository = inventoryComponentRepository;
        this.findingDeltaQueueService = findingDeltaQueueService;
        this.orgCveRecordService = orgCveRecordService;
        this.tenantRepository = tenantRepository;
        this.softwareIdentitySummaryProjectionService = softwareIdentitySummaryProjectionService;
        this.qualityIssueProjectionService = qualityIssueProjectionService;
        this.tenantWorkRunner = tenantWorkRunner;
    }

    @org.springframework.beans.factory.annotation.Autowired
    public void setBackgroundTaskExecutionPolicy(BackgroundTaskExecutionPolicy backgroundTaskExecutionPolicy) {
        this.backgroundTaskExecutionPolicy = backgroundTaskExecutionPolicy == null
                ? BackgroundTaskExecutionPolicy.allowAll()
                : backgroundTaskExecutionPolicy;
    }

    private com.prototype.vulnwatch.service.vulningestion.VulnerabilitySyncRunService durableRuns;
    private org.springframework.transaction.support.TransactionTemplate mutations;

    @org.springframework.beans.factory.annotation.Autowired
    void configureDurableRuns(com.prototype.vulnwatch.service.vulningestion.VulnerabilitySyncRunService runs,
                              org.springframework.transaction.PlatformTransactionManager manager) {
        this.durableRuns = runs;
        this.mutations = new org.springframework.transaction.support.TransactionTemplate(manager);
    }

    @Value("${app.eol.catalog-refresh-cron:0 0 2 * * SUN}") private String catalogCron;
    @Value("${app.eol.release-refresh-cron:0 0 3 * * SUN}") private String releaseCron;
    @Value("${app.eol.resolve-mappings-cron:0 30 3 * * SUN}") private String mappingCron;
    @Value("${app.eol.denormalize-cron:0 0 4 * * SUN}") private String denormalizeCron;
    @Value("${app.eol.lifecycle-date-sweep-cron:0 15 0 * * *}") private String dateSweepCron;

    public SyncTriggerResponse triggerCatalogRefresh() { return queue("EOL_CATALOG_REFRESH"); }
    public SyncTriggerResponse triggerReleaseRefresh() { return queue("EOL_RELEASE_REFRESH"); }
    public SyncTriggerResponse triggerMappingResolve() { return queue("EOL_MAPPING_RESOLVE"); }
    public SyncTriggerResponse triggerDenormalize() { return queue("EOL_DENORMALIZE"); }
    public SyncTriggerResponse triggerFullRefresh() { return queue("EOL_FULL_REFRESH"); }

    private SyncTriggerResponse queue(String type) {
        if (!enabled) throw new org.springframework.web.server.ResponseStatusException(
                org.springframework.http.HttpStatus.CONFLICT, "EOL refresh is disabled");
        return TenantContext.runAsPlatform(() -> durableRuns.prepareQueuedRun(type, List.of(type))
                .toResponse("EOL refresh already accepted", "EOL refresh queued"));
    }

    private void schedule(String type, String cron) {
        if (!enabled || !backgroundTaskExecutionPolicy.allowsBackgroundTask("eol.schedule")) return;
        Instant occurrence = ScheduleOccurrence.due(cron, Instant.now());
        if (occurrence == null) {
            LOG.warn("EOL callback missed its one-minute admission window: {}", type);
            return;
        }
        TenantContext.runAsPlatform(() -> durableRuns.prepareScheduledRun(type, occurrence));
    }

    /** Called only inside the durable worker's owned attempt. */
    public void executeQueuedRun(java.util.UUID runId) {
        if (!backgroundTaskExecutionPolicy.allowsBackgroundTask("eol.execute")) return;
        SyncRun run = durableRuns.markRunning(runId);
        try {
            if (!enabled) throw new IllegalStateException("EOL refresh is disabled");
            int count = switch (run.getSyncType()) {
                case "EOL_CATALOG_REFRESH" -> runCatalogRefresh();
                case "EOL_RELEASE_REFRESH" -> runReleaseRefresh();
                case "EOL_MAPPING_RESOLVE" -> runMappingResolveAcrossTenants();
                case "EOL_DENORMALIZE" -> runDenormalizeAcrossTenants();
                case "EOL_DATE_SWEEP" -> runDateSweepAcrossTenants();
                // Mapping comes before releases: releases are only fetched for mapped products.
                case "EOL_FULL_REFRESH" -> runCatalogRefresh() + runMappingResolveAcrossTenants()
                        + runReleaseRefresh() + runDenormalizeAcrossTenants();
                default -> throw new IllegalArgumentException("Unsupported EOL work type");
            };
            durableRuns.completeRun(run, "completed", 0, 0, count, 0, null);
        } catch (com.prototype.vulnwatch.service.vulningestion.VulnerabilityAttemptService.StaleAttemptException stale) {
            throw stale;
        } catch (RuntimeException failure) {
            durableRuns.completeRun(run, "failed", 0, 0, 0, 1, failure.getMessage());
        }
    }

    private int runDateSweepAcrossTenants() {
        DenormalizeAccumulator total = new DenormalizeAccumulator();
        forEachTenant(tenant -> total.add(runLifecycleDateSweep()));
        return total.count();
    }

    private void forEachTenant(java.util.function.Consumer<Tenant> work) {
        RuntimeException incomplete = null;
        for (Tenant tenant : tenantRepository.findAllByOrderByCreatedAtAsc()) {
            if (!"ACTIVE".equalsIgnoreCase(tenant.getStatus())) continue;
            try { tenantWorkRunner.runScoped(tenant, () -> work.accept(tenant)); }
            catch (com.prototype.vulnwatch.service.vulningestion.VulnerabilityAttemptService.StaleAttemptException stale) {
                throw stale;
            } catch (RuntimeException failure) {
                String tenantRef = tenantReference(tenant);
                String detail = failureDetail(failure);
                IllegalStateException tenantFailure = new IllegalStateException(
                        "EOL tenant publication failed for " + tenantRef + ": " + detail,
                        failure);
                LOG.warn(tenantFailure.getMessage(), failure);
                if (incomplete == null) {
                    incomplete = new IllegalStateException(
                            "EOL tenant publication is incomplete; first failure for " + tenantRef + ": " + detail,
                            tenantFailure);
                } else {
                    incomplete.addSuppressed(tenantFailure);
                }
            }
        }
        if (incomplete != null) throw incomplete;
    }

    private String tenantReference(Tenant tenant) {
        if (tenant == null) {
            return "unknown tenant";
        }
        String schema = tenant.getSchemaName();
        return "tenant " + tenant.getId()
                + (schema == null || schema.isBlank() ? "" : " (schema " + schema + ")");
    }

    private String failureDetail(Throwable failure) {
        Throwable current = failure;
        while (current.getCause() != null
                && (current.getMessage() == null || current.getMessage().isBlank())) {
            current = current.getCause();
        }
        String message = current.getMessage();
        return message == null || message.isBlank() ? current.getClass().getSimpleName() : message;
    }

    // -------------------------------------------------------------------------
    // Job 1: Full catalog refresh — batch JDBC upsert
    // -------------------------------------------------------------------------

    @Scheduled(zone = "UTC", cron = "${app.eol.catalog-refresh-cron:0 0 2 * * SUN}")
    public void fullCatalogRefresh() {
        schedule("EOL_CATALOG_REFRESH", catalogCron);
    }

    private int runCatalogRefresh() {
        LOG.info("Starting EOL full catalog refresh");
        List<EolProductSummary> products = eolApiClient.fetchAllProducts();
        if (products.isEmpty()) {
            throw new IllegalStateException("EOL catalog API returned 0 products — possible network or API issue");
        }

        List<Object[]> params = new ArrayList<>(products.size());
        for (EolProductSummary product : products) {
            if (product.slug() == null || product.slug().isBlank()) continue;
            String[] cpe = extractCpeComponents(product.cpe());
            String[] purl = extractPurlComponents(product.purl());
            List<String> names = new ArrayList<>(product.aliases() == null ? List.of() : product.aliases());
            names.addAll(product.identifiers());
            String aliasesStr = names.isEmpty() ? null : String.join(",", names);
            params.add(new Object[]{
                    product.slug(), product.label(),
                    cpe[0], cpe[1], purl[0], purl[1],
                    aliasesStr
            });
        }

        int total = 0;
        for (int i = 0; i < params.size(); i += CATALOG_BATCH_SIZE) {
            List<Object[]> batch = params.subList(i, Math.min(i + CATALOG_BATCH_SIZE, params.size()));
            int[] counts = mutations.execute(status -> jdbcTemplate.batchUpdate(CATALOG_UPSERT_SQL, batch));
            for (int c : counts) total += Math.max(0, c);
        }
        LOG.info("EOL catalog upserted {} / {} products", total, products.size());
        return total;
    }

    // -------------------------------------------------------------------------
    // Job 2: Release data refresh — conditional fetch using Last-Modified
    // -------------------------------------------------------------------------

    @Scheduled(zone = "UTC", cron = "${app.eol.release-refresh-cron:0 0 3 * * SUN}")
    public void releaseDataRefresh() {
        schedule("EOL_RELEASE_REFRESH", releaseCron);
    }

    private int runReleaseRefresh() {
        LOG.info("Starting EOL release data refresh for tracked products");
        List<String> trackedSlugs = mappingRepository.findDistinctMappedSlugs();

        Map<String, String> lastModifiedBySlug = catalogRepository.findAll().stream()
                .filter(c -> c.getConditionalLastModified() != null)
                .collect(Collectors.toMap(
                        EolProductCatalog::getSlug,
                        EolProductCatalog::getConditionalLastModified,
                        (a, b) -> a));
        Set<String> slugsWithReleases = releaseRepository.countReleasesByProductSlug().stream()
                .map(row -> String.valueOf(row[0]))
                .collect(Collectors.toSet());

        int refreshed = 0;
        int skipped = 0;
        int failed = 0;

        for (String slug : trackedSlugs) {
            try {
                String ifModifiedSince = slugsWithReleases.contains(slug) ? lastModifiedBySlug.get(slug) : null;
                EolReleaseFetchResult result = eolApiClient.fetchProductReleasesConditional(slug, ifModifiedSince);
                if (result.notModified()) {
                    skipped++;
                    continue;
                }
                mutations.executeWithoutResult(status -> {
                    refreshReleasesForSlug(slug, result.cycles());
                    if (result.lastModified() != null) updateCatalogLastModified(slug, result.lastModified());
                });
                refreshed++;
            } catch (com.prototype.vulnwatch.service.vulningestion.VulnerabilityAttemptService.StaleAttemptException stale) {
                throw stale;
            } catch (Exception e) {
                failed++;
                LOG.warn("Failed to refresh releases for slug '{}': {}", slug, e.getMessage());
            }
        }

        LOG.info("EOL release refresh — refreshed {}, skipped (304) {}, failed {} of {} slugs",
                refreshed, skipped, failed, trackedSlugs.size());
        if (failed > 0) throw new IllegalStateException("EOL release refresh is incomplete: " + failed + " slugs failed");
        return refreshed;
    }

    @Transactional
    void refreshReleasesForSlug(String slug, List<EolCycleData> cycles) {
        if (cycles == null || cycles.isEmpty()) return;

        Set<String> published = cycles.stream().map(EolCycleData::cycle).collect(Collectors.toSet());
        releaseRepository.deleteAllInBatch(releaseRepository.findByProductSlug(slug).stream()
                .filter(release -> !published.contains(release.getCycle()))
                .toList());

        for (EolCycleData cycle : cycles) {
            Optional<EolRelease> existing = releaseRepository.findByProductSlugAndCycle(slug, cycle.cycle());
            EolRelease release = existing.orElseGet(EolRelease::new);

            release.setProductSlug(slug);
            release.setCycle(cycle.cycle());
            release.setReleaseDate(cycle.releaseDate());
            release.setEolDate(cycle.eolDate());
            release.setEolBoolean(cycle.eolBoolean());
            release.setSupportEndDate(cycle.supportEndDate());
            release.setExtendedSupportDate(cycle.extendedSupportDate());
            release.setLatestVersion(cycle.latestVersion());
            release.setLatestReleaseDate(cycle.latestReleaseDate());
            release.setLts(cycle.lts());
            release.setEol(cycle.isEol());
            release.setEoas(cycle.isEoas());
            release.setEoes(cycle.isEoes());
            release.setDiscontinued(cycle.discontinued());
            release.setSecuritySupportDate(cycle.securitySupportDate());
            release.setOfficialSourceUrl(cycle.officialSourceUrl());
            release.setSupportPhase(computeSupportPhase(
                    cycle.discontinued(), cycle.isEol(), cycle.isEoas(), cycle.isEoes(), cycle.lts()));
            release.touch();
            releaseRepository.save(release);
        }
    }

    private void updateCatalogLastModified(String slug, String lastModified) {
        jdbcTemplate.update(
                "UPDATE eol_product_catalog SET last_modified = ?, last_fetched_at = now(), updated_at = now() WHERE slug = ?",
                EolProductCatalog.RELEASE_FORMAT + lastModified, slug);
    }

    // -------------------------------------------------------------------------
    // Job 3: Resolve SoftwareIdentity → EOL slug mappings
    // -------------------------------------------------------------------------

    @Scheduled(zone = "UTC", cron = "${app.eol.resolve-mappings-cron:0 30 3 * * SUN}")
    public void resolveInstanceMappings() {
        schedule("EOL_MAPPING_RESOLVE", mappingCron);
    }

    private int runMappingResolve() {
        LOG.info("Starting EOL slug mapping resolution");
        return slugResolverService.resolveAll();
    }

    private int runMappingResolveAcrossTenants() {
        DenormalizeAccumulator accumulator = new DenormalizeAccumulator();
        forEachTenant(tenant -> accumulator.add(runMappingResolve()));
        return accumulator.count();
    }

    // -------------------------------------------------------------------------
    // Job 4: Denormalize EOL status — set-based DISTINCT ON rewrite
    // -------------------------------------------------------------------------

    @Scheduled(zone = "UTC", cron = "${app.eol.denormalize-cron:0 0 4 * * SUN}")
    public void denormalizeEolStatus() {
        schedule("EOL_DENORMALIZE", denormalizeCron);
    }

    private int runDenormalizeAcrossTenants() {
        DenormalizeAccumulator accumulator = new DenormalizeAccumulator();
        forEachTenant(tenant -> accumulator.add(runDenormalize(tenant)));
        return accumulator.count();
    }

    private int runDenormalize(Tenant tenant) {
        LOG.info("Starting EOL status denormalization");
        int instancesUpdated = denormalize("software_instances", null).size();
        List<UUID> components = denormalize("inventory_components", null);
        LOG.info("EOL denormalization — changed {} software_instances, {} inventory_components",
                instancesUpdated, components.size());
        findingDeltaQueueService.enqueueLifecycleDeltas(tenant.getId(), components, "eol-denormalize");
        // This method is already running inside the tenant's transaction. Calling
        // refreshAll() would switch to platform context inside that transaction,
        // which is rejected by TenantSchemaExecutionService. Refresh only the
        // tenant currently being processed instead.
        softwareIdentitySummaryProjectionService.refreshTenant(tenant);
        return instancesUpdated + components.size();
    }

    private static final class DenormalizeAccumulator {
        private int count;

        void add(int value) {
            count += value;
        }

        int count() {
            return count;
        }
    }

    public int refreshConfirmedMapping(String normalizedKey) {
        LOG.info("Refreshing EOL projection for confirmed mapping '{}'", normalizedKey);
        int instancesUpdated = denormalize("software_instances", normalizedKey).size();
        List<UUID> components = denormalize("inventory_components", normalizedKey);
        enqueueLifecycleDeltas(components, "eol-confirmed-mapping");
        softwareIdentitySummaryProjectionService.refreshByNormalizedKey(normalizedKey);
        return instancesUpdated + components.size();
    }

    @Scheduled(zone = "UTC", cron = "${app.eol.lifecycle-date-sweep-cron:0 15 0 * * *}")
    public void lifecycleDateSweep() {
        schedule("EOL_DATE_SWEEP", dateSweepCron);
    }

    int runLifecycleDateSweep() {
        LocalDate today = LocalDate.now(java.time.ZoneOffset.UTC);
        LocalDate eosThreshold = today.plusDays(EolConstants.NEAR_EOL_THRESHOLD_DAYS);
        List<java.util.UUID> candidateIds = inventoryComponentRepository.findLifecycleTransitionComponentIds(today, eosThreshold);
        if (candidateIds.isEmpty()) {
            return 0;
        }

        Instant now = Instant.now();
        List<com.prototype.vulnwatch.domain.InventoryComponent> components = inventoryComponentRepository.findAllById(candidateIds);
        List<com.prototype.vulnwatch.domain.InventoryComponent> changedComponents = new ArrayList<>();
        Map<java.util.UUID, List<java.util.UUID>> componentIdsByTenant = new LinkedHashMap<>();

        for (com.prototype.vulnwatch.domain.InventoryComponent component : components) {
            if (component.getTenant() == null || component.getTenant().getId() == null || component.getId() == null) {
                continue;
            }
            componentIdsByTenant
                    .computeIfAbsent(component.getTenant().getId(), ignored -> new ArrayList<>())
                    .add(component.getId());

            boolean changed = false;
            if (component.getEolDate() != null && !today.isBefore(component.getEolDate()) && !Boolean.TRUE.equals(component.getIsEol())) {
                component.setIsEol(true);
                changed = true;
            }
            if (changed || component.getEolCheckedAt() == null) {
                component.setEolCheckedAt(now);
                changed = true;
            }
            if (changed) {
                changedComponents.add(component);
            }
        }

        if (!changedComponents.isEmpty()) {
            inventoryComponentRepository.saveAll(changedComponents);
        }
        componentIdsByTenant.forEach((tenantId, componentIds) ->
                findingDeltaQueueService.enqueueLifecycleDeltas(tenantId, componentIds, "eol-date-sweep"));
        return candidateIds.size();
    }

    private void refreshOrgCveEolCounts() {
        try {
            List<Tenant> tenants = tenantRepository.findAllByOrderByCreatedAtAsc();
            for (Tenant tenant : tenants) {
                int updated = orgCveRecordService.refreshForTenant(tenant);
                LOG.info("EOL denormalization — refreshed org_cve_records for tenant {}: {} records updated",
                        tenant.getId(), updated);
            }
        } catch (Exception e) {
            LOG.warn("EOL denormalization — org_cve_records refresh failed: {}", e.getMessage());
        }
    }

    private void enqueueLifecycleDeltas(List<UUID> componentIds, String sourceTag) {
        Map<UUID, List<UUID>> componentIdsByTenant = inventoryComponentRepository.findAllById(componentIds).stream()
                .filter(component -> component.getTenant() != null && component.getTenant().getId() != null && component.getId() != null)
                .collect(Collectors.groupingBy(
                        component -> component.getTenant().getId(),
                        LinkedHashMap::new,
                        Collectors.mapping(component -> component.getId(), Collectors.toList())
                ));
        componentIdsByTenant.forEach((tenantId, ids) ->
                findingDeltaQueueService.enqueueLifecycleDeltas(tenantId, ids, sourceTag));
    }

    // NOTE: software_instances rows are read by HostInventoryReadService (host asset detail view),
    // not by the CVE correlation path. This denormalization is therefore NOT dead code even though
    // inventory_components is the primary target for CVE/finding workflows.
    /**
     * Writes the best-matching release cycle to every row, and clears rows that no longer have one. Only rows whose
     * values change are written: any update to inventory_components schedules a re-evaluation of the whole tenant.
     *
     * @return ids of the changed rows
     */
    private List<UUID> denormalize(String table, String normalizedKey) {
        String sql = denormalizeSql(table, normalizedKey != null);
        try {
            return normalizedKey == null
                    ? jdbcTemplate.queryForList(sql, UUID.class)
                    : jdbcTemplate.queryForList(sql, UUID.class, normalizedKey);
        } catch (Exception e) {
            throw new IllegalStateException(table + " EOL denormalization failed", e);
        }
    }

    static String denormalizeSql(String table, boolean forOneKey) {
        return """
                WITH best_cycle AS (
                %s
                )
                UPDATE %s target
                SET
                    eol_slug                 = resolved.eol_slug,
                    eol_cycle                = resolved.cycle,
                    eol_date                 = resolved.eol_date,
                    is_eol                   = resolved.is_eol,
                    eol_support_end_date     = resolved.support_end_date,
                    support_phase            = resolved.support_phase,
                    latest_supported_version = resolved.latest_version,
                    eol_checked_at           = now()
                FROM (
                    SELECT current.id AS row_id, best.*
                    FROM %s current
                    LEFT JOIN software_identities sid ON sid.id = current.software_identity_id
                    LEFT JOIN best_cycle best ON best.id = current.id
                    WHERE (best.id IS NOT NULL OR current.eol_slug IS NOT NULL OR current.is_eol IS NOT NULL
                           OR current.eol_date IS NOT NULL OR current.eol_support_end_date IS NOT NULL)
                    %s
                ) resolved
                WHERE target.id = resolved.row_id
                  AND ROW(target.eol_slug, target.eol_cycle, target.eol_date, target.is_eol,
                          target.eol_support_end_date, target.support_phase, target.latest_supported_version)
                      IS DISTINCT FROM
                      ROW(resolved.eol_slug, resolved.cycle, resolved.eol_date, resolved.is_eol,
                          resolved.support_end_date, resolved.support_phase, resolved.latest_version)
                RETURNING target.id
                """.formatted(bestCycleSql(table), table, table,
                forOneKey ? "AND " + SoftwareIdentityKey.sql("sid") + " = ?" : "");
    }

    /** One row per inventory row that has a mapped product and a release cycle for its version. */
    static String bestCycleSql(String table) {
        return """
                    SELECT DISTINCT ON (installed.id)
                        installed.id,
                        m.eol_slug,
                        r.cycle,
                        r.eol_date,
                        (r.is_eol OR coalesce(r.eol_date <= (now() AT TIME ZONE 'UTC')::date, false)) AS is_eol,
                        r.support_end_date,
                        r.support_phase,
                        r.latest_version
                    FROM %s installed
                    JOIN software_identities sid ON sid.id = installed.software_identity_id
                    JOIN software_eol_mapping m ON (
                            m.software_identity_id = sid.id
                            OR (m.software_identity_id IS NULL AND m.normalized_key = %s)
                    )
                    JOIN eol_release r ON r.product_slug = m.eol_slug AND %s
                    ORDER BY installed.id, m.confirmed DESC, (m.software_identity_id IS NULL), length(r.cycle) DESC
                """.formatted(table, SoftwareIdentityKey.sql("sid"),
                EolCycleMatch.sql("installed.normalized_version", "r.cycle"));
    }

    // -------------------------------------------------------------------------
    // Support phase derivation
    // -------------------------------------------------------------------------

    /**
     * Derives a human-readable support phase label from EOL lifecycle flags.
     *
     * Phase precedence (highest to lowest):
     *  discontinued → eol → extended → lts → active
     *
     * "eol" is set when isEol=true OR isEoes=true (extended support also ended).
     * "extended" means active support ended (isEoas=true) but extended is still running.
     * "lts" means the cycle is long-term-supported and active support has not ended.
     */
    static String computeSupportPhase(boolean discontinued, boolean isEol,
                                       Boolean isEoas, Boolean isEoes, boolean lts) {
        if (discontinued)                         return "discontinued";
        if (isEol || Boolean.TRUE.equals(isEoes)) return "eol";
        if (Boolean.TRUE.equals(isEoas))          return "extended";
        return lts ? "lts" : "active";
    }

    // -------------------------------------------------------------------------
    // CPE / PURL parsing helpers for batch upsert
    // -------------------------------------------------------------------------

    /** Returns [vendor, product] from a CPE string, or [null, null] if absent or unparseable. */
    private String[] extractCpeComponents(String cpe) {
        if (cpe == null || cpe.isBlank()) return new String[]{null, null};
        try {
            CpeUtil.ParsedCpe parsed = CpeUtil.parse(cpe + ":*:*:*:*:*:*:*:*:*");
            return new String[]{
                    parsed.vendor().isBlank() ? null : parsed.vendor(),
                    parsed.product().isBlank() ? null : parsed.product()
            };
        } catch (Exception e) {
            return new String[]{null, null};
        }
    }

    /** Returns [type, namespace] from a PURL string, or [null, null] if unparseable. */
    private String[] extractPurlComponents(String purl) {
        if (purl == null || purl.isBlank()) return new String[]{null, null};
        try {
            String stripped = purl.startsWith("pkg:") ? purl.substring(4) : purl;
            int slashIdx = stripped.indexOf('/');
            if (slashIdx < 0) {
                return new String[]{stripped.split("@")[0].toLowerCase(Locale.ROOT), null};
            }
            String type = stripped.substring(0, slashIdx).toLowerCase(Locale.ROOT);
            String remainder = stripped.substring(slashIdx + 1);
            int nextSlash = remainder.indexOf('/');
            String namespace = nextSlash > 0
                    ? remainder.substring(0, nextSlash).toLowerCase(Locale.ROOT)
                    : remainder.split("@")[0].split("#")[0].toLowerCase(Locale.ROOT);
            return new String[]{type, namespace.isBlank() ? null : namespace};
        } catch (Exception e) {
            LOG.debug("Failed to parse PURL for catalog batch upsert: {}", purl);
            return new String[]{null, null};
        }
    }
}
