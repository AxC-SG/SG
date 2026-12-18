package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.client.GithubApiClient;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvEvent;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvPackage;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvRange;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.InventoryComponentStatus;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.GithubSbomIngestionBatchResponse;
import com.prototype.vulnwatch.dto.GithubSbomIngestionRequest;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import com.prototype.vulnwatch.repo.RiskPolicyRepository;
import com.prototype.vulnwatch.domain.SyncRun;
import com.prototype.vulnwatch.repo.SyncRunRepository;
import com.prototype.vulnwatch.service.vulningestion.OsvObservationNormalizer;
import com.prototype.vulnwatch.service.vulningestion.VulnerabilitySyncRunService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.ReviewedIntelligenceTestSupport;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * A repository's MCP configuration and workflows become components of the repository asset through the normal BOM
 * pipeline (offline GitHub responses): a pinned coding-agent action with a HIGH advisory becomes a finding, unpinned
 * declarations are reported as not assessed, and a later scan with nothing assessable withdraws the earlier one.
 */
@SpringBootTest(properties = {
        "app.security.api-key=test-api-key",
        "app.correlation.backfill-targets-on-startup=false"
})
@ActiveProfiles("postgres")
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class RepositoryAiConfigScanPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("repository_ai_config_scan");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        registry.add("DB_URL", DATABASE::url);
        registry.add("DB_USERNAME", DATABASE::username);
        registry.add("DB_PASSWORD", DATABASE::password);
    }

    @MockitoBean private GithubApiClient github;
    @Autowired private SbomIngestionService ingestion;
    @Autowired private OsvObservationNormalizer normalizer;
    @Autowired private FindingService findingService;
    @Autowired private TenantService tenantService;
    @Autowired private AssetRepository assetRepository;
    @Autowired private InventoryComponentRepository inventoryComponentRepository;
    @Autowired private FindingRepository findingRepository;
    @Autowired private RiskPolicyRepository riskPolicyRepository;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private VulnerabilitySyncRunService runs;
    @Autowired private ApplicationContext context;
    @Autowired private IngestionJobService jobs;
    @Autowired private IngestionJobWorkerService worker;
    @Autowired private SyncRunRepository syncRuns;

    private String cve;

    @BeforeEach
    void reset() throws Exception {
        jdbcTemplate.execute("TRUNCATE TABLE tenant_default.assets CASCADE");
        Tenant tenant = tenantService.getDefaultTenant();
        RiskPolicy policy = riskPolicyRepository.findByTenant(tenant).orElseGet(() -> {
            RiskPolicy created = new RiskPolicy();
            created.setTenant(tenant);
            return created;
        });
        policy.setFindingGenerationMode(RiskPolicy.FindingGenerationMode.AUTO);
        policy.touch();
        riskPolicyRepository.save(policy);

        cve = "CVE-2099-7" + (1000 + (int) (Math.random() * 8000));
        OsvAffected affected = new OsvAffected();
        affected.setPackage_info(OsvPackage.builder().ecosystem("GitHub Actions").name("anthropics/claude-code-action").build());
        affected.setRanges(List.of(new OsvRange("ECOSYSTEM",
                List.of(new OsvEvent("0", null, null), new OsvEvent(null, "1.0.5", null)))));
        OsvVulnerability record = OsvVulnerability.builder().id("OSVTEST-" + cve).aliases(List.of(cve))
                .summary("Prompt injection runs tools").modified(Instant.parse("2026-12-01T00:00:00Z"))
                .affected(List.of(affected)).build();
        var run = runs.createRunningRun("OSV");
        normalizer.stage(withSeverity(record, "HIGH"));
        runs.completeRun(run, "completed", 1, 1, 0, 0, null);
        ReviewedIntelligenceTestSupport.publishAll(context);
    }

    @Test
    void pinnedAiConfigBecomesRepositoryComponentsAndAVulnerableActionAFinding() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        String owner = "acme-" + UUID.randomUUID().toString().substring(0, 8);
        repository(owner, Map.of(
                ".mcp.json", """
                        {"mcpServers": {
                          "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"]},
                          "remote": {"command": "npx", "args": ["mcp-remote@latest", "https://example.test/mcp"]}
                        }}
                        """,
                ".github/workflows/review.yml", """
                        jobs:
                          review:
                            steps:
                              - uses: actions/checkout@v4
                              - uses: anthropics/claude-code-action@v1.0.3
                        """));

        GithubSbomIngestionBatchResponse response = scan(tenant, owner);

        assertEquals(2, response.componentsIngested());
        assertEquals(List.of("NOT_ASSESSED", "NOT_ASSESSED"), response.results().stream()
                .map(result -> result.status()).filter("NOT_ASSESSED"::equals).toList());
        Asset asset = assetRepository.findByIdentifier("github:" + owner + "/agents").orElseThrow();
        assertEquals(AssetType.APPLICATION, asset.getType());
        Map<String, InventoryComponent> byPurl = activeComponents(asset);
        assertEquals(java.util.Set.of(
                "pkg:github/anthropics/claude-code-action@1.0.3",
                "pkg:npm/%40modelcontextprotocol/server-github@2025.4.8"), byPurl.keySet());

        InventoryComponent action = byPurl.get("pkg:github/anthropics/claude-code-action@1.0.3");
        findingService.recomputeOnSoftwareDelta(tenant.getId(), action.getId());
        List<Finding> findings = findingRepository.findByComponent(action);
        assertEquals(1, findings.size());
        assertEquals(cve, findings.get(0).getVulnerability().getExternalId());

        String evidence = jdbcTemplate.queryForObject("""
                SELECT u.evidence_json FROM tenant_default.sbom_uploads u
                WHERE u.asset_id = ? ORDER BY u.uploaded_at DESC LIMIT 1
                """, String.class, asset.getId());
        assertTrue(evidence.contains("\"pinning\":\"FLOATING_TAG\""), evidence);
        assertTrue(evidence.contains("\"pinning\":\"TAG\""), evidence);

        // The workflow is removed and the remaining MCP server is unpinned: nothing assessable is left.
        repository(owner, Map.of(".mcp.json", """
                {"mcpServers": {"remote": {"command": "npx", "args": ["mcp-remote@latest"]}}}
                """));
        GithubSbomIngestionBatchResponse rescan = scan(tenant, owner);

        assertEquals(0, rescan.componentsIngested());
        String state = jdbcTemplate.queryForObject("""
                SELECT r.status FROM tenant_default.bom_sources s
                JOIN tenant_default.bom_ingestion_records r ON r.id = s.current_bom_id
                WHERE s.source_key = ?
                """, String.class, BomIngestionOrchestrator.githubAiConfigSourceKey("github:" + owner + "/agents"));
        assertEquals("SUPERSEDED", state);
    }

    @Test
    void queuedRepositoryRunDispatchesTheAiConfigPath() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        String owner = "queued-" + UUID.randomUUID().toString().substring(0, 8);
        repository(owner, Map.of(".codex/config.toml", """
                [mcp_servers.fetch]
                command = "uvx"
                args = ["mcp-server-fetch==2025.4.7"]
                """));
        var request = new GithubSbomIngestionRequest(owner, "agents", false, AssetType.APPLICATION, null, null,
                GithubSbomSourceService.PATH_REPOSITORY_AI_CONFIG);

        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            SyncRun run = new SyncRun();
            run.setTenant(tenant);
            run.setRunScope("TENANT_INVENTORY");
            run.setSyncType(GithubSbomSourceService.SYNC_TYPE_GITHUB_REPOSITORY_AI_CONFIG);
            run.setStatus("queued");
            run = syncRuns.save(run);
            var accepted = jobs.enqueueGithubRepositoryJob(tenant, request, run.getId(), null, "ai-config-it");
            assertTrue(jobs.claimPendingJobs(tenant, 1, 1).stream()
                    .anyMatch(claimed -> claimed.jobId().equals(accepted.jobId())));
            worker.execute(tenant.getId(), accepted.jobId());
            var finished = jobs.loadJob(tenant.getId(), accepted.jobId());
            assertEquals(IngestionJobService.STATUS_SUCCEEDED, finished.getStatus(), finished.getFailureMessage());
            assertEquals("completed", syncRuns.findById(run.getId()).orElseThrow().getStatus());
        } finally {
            TenantContext.clear();
        }
        Asset asset = assetRepository.findByIdentifier("github:" + owner + "/agents").orElseThrow();
        assertEquals(java.util.Set.of("pkg:pypi/mcp-server-fetch@2025.4.7"), activeComponents(asset).keySet());
    }

    private GithubSbomIngestionBatchResponse scan(Tenant tenant, String owner) throws Exception {
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            return ingestion.ingestAiConfigFromGithub(tenant, new GithubSbomIngestionRequest(
                    owner, "agents", false, AssetType.APPLICATION, null, null, "repository/ai-config"));
        } finally {
            TenantContext.clear();
        }
    }

    private void repository(String owner, Map<String, String> files) throws Exception {
        List<GithubApiClient.GithubRepoFileRef> refs = files.entrySet().stream()
                .map(file -> new GithubApiClient.GithubRepoFileRef(file.getKey(), "sha-" + file.getKey().hashCode(),
                        file.getValue().length()))
                .toList();
        when(github.listRepoFiles(eq(owner), eq("agents"), any())).thenReturn(refs);
        for (Map.Entry<String, String> file : files.entrySet()) {
            when(github.fetchRepoFileContent(owner, "agents", file.getKey()))
                    .thenReturn(file.getValue().getBytes(StandardCharsets.UTF_8));
        }
    }

    private Map<String, InventoryComponent> activeComponents(Asset asset) {
        return inventoryComponentRepository.findByAsset(asset).stream()
                .filter(component -> component.getComponentStatus() == InventoryComponentStatus.ACTIVE)
                .collect(Collectors.toMap(InventoryComponent::getPurl, component -> component, (a, b) -> a));
    }

    /** The advisory's declared severity, as OSV carries it in database_specific. */
    private static OsvVulnerability withSeverity(OsvVulnerability record, String severity) {
        var declared = new com.prototype.vulnwatch.client.http.OsvApiClient.OsvDatabaseSpecific();
        declared.setSeverity(severity);
        record.setDatabase_specific(declared);
        return record;
    }
}
