package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.aisecurity.service.AiArtifactGroupService;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import com.prototype.vulnwatch.service.assetidentity.AssetIdentityObservationService.HostSignals;
import com.prototype.vulnwatch.service.assetidentity.CanonicalReadService.Reader;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * Asset dedup phases 3-7 on PostgreSQL: medium-key rules and suggestions, image and repository linking, tenant
 * exclusions, the duplicate-ratio baseline, reader switches with grouped findings and one ticket per canonical asset,
 * AI artifact grouping, and Azure ID casing.
 */
@PostgresIntegrationTest
@TestPropertySource(properties = {"spring.main.allow-circular-references=true", "app.asset-linking.enabled=false",
        "app.ai-artifact-groups.enabled=false"})
class AssetLinkingPhasesPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("asset_linking_phases");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService tenantSchemaMigrationService;
    @Autowired private TenantWorkRunner runner;
    @Autowired private AssetRepository assetRepository;
    @Autowired private AssetIdentityObservationService observations;
    @Autowired private AssetLinkingService linking;
    @Autowired private CanonicalReadService reads;
    @Autowired private AiArtifactGroupService aiGroups;
    @Autowired private JdbcTemplate jdbc;
    @Autowired @Qualifier("platformJdbcTemplate") private JdbcTemplate platformJdbc;

    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;

    private Tenant tenant;

    @BeforeEach
    void freshTenant() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        tenant = tenantService.createTenant("Phases " + suffix, "phases-" + suffix, "pilot", null);
        tenantSchemaMigrationService.provisionNewTenant(tenant);
    }

    private UUID asset(AssetType type, String identifier, String name) {
        return runner.runScoped(tenant, () -> {
            Asset asset = new Asset();
            asset.setTenant(tenant);
            asset.setType(type);
            asset.setIdentifier(identifier);
            asset.setName(name);
            asset.setState(AssetState.ACTIVE);
            return assetRepository.saveAndFlush(asset).getId();
        });
    }

    private void observe(UUID assetId, String source, String hostname, String serial, String bios, List<String> macs, List<String> ips) {
        runner.runScoped(tenant, () -> observations.observeHost(assetId,
                new HostSignals(source, null, hostname, serial, bios, null, null, null, macs, ips)));
    }

    private AssetLinkingService.Summary reconcile() {
        return runner.runScoped(tenant, () -> linking.reconcile("system"));
    }

    private UUID canonicalOf(UUID assetId) {
        return runner.runScoped(tenant, () -> jdbc.queryForObject(
                "SELECT canonical_asset_id FROM canonical_asset_member WHERE asset_id = ?", UUID.class, assetId));
    }

    private <T> T scoped(java.util.function.Supplier<T> work) {
        return runner.runScoped(tenant, work);
    }

    @Test
    void mediumKeysLinkAndWeakKeysOnlySuggest() {
        UUID sccm = asset(AssetType.HOST, "ci:16777220", "OTTER-01");
        UUID intune = asset(AssetType.HOST, "patch-device:intune:9a", "otter-01");
        UUID bigfix = asset(AssetType.HOST, "patch-device:bigfix:77", "db-07");
        UUID servicenow = asset(AssetType.HOST, "ci:db07", "db-07");
        observe(sccm, "sccm", "OTTER-01", null, null, List.of("00:1A:2B:3C:4D:5E"), List.of());
        observe(intune, "patch-intune", "otter-01", null, null, List.of("001a2b3c4d5e"), List.of());
        observe(bigfix, "patch-bigfix", "db-07", null, null, List.of(), List.of("10.1.2.3"));
        observe(servicenow, "servicenow", "db-07", null, null, List.of(), List.of("10.1.2.3"));

        reconcile();

        assertThat(canonicalOf(sccm)).isEqualTo(canonicalOf(intune));
        assertThat(canonicalOf(bigfix)).isNotEqualTo(canonicalOf(servicenow));
        assertThat(scoped(() -> jdbc.queryForList("SELECT DISTINCT rule FROM asset_link_edge", String.class))).containsExactly("H5");
        List<Map<String, Object>> suggestions = scoped(() -> jdbc.queryForList(
                "SELECT id, evidence ->> 'rule' AS rule FROM asset_link_review_item WHERE kind = 'SUGGESTION' AND status = 'OPEN'"));
        assertThat(suggestions).singleElement().satisfies(row -> assertThat(row.get("rule")).isEqualTo("H7"));

        // A reviewer accepts the suggestion: the pair is pinned and linked, and the suggestion is resolved.
        UUID itemId = (UUID) suggestions.get(0).get("id");
        String token = scoped(() -> linking.preview(AssetLinkingService.Action.RESOLVE, null, null, itemId,
                AssetLinkingService.Resolution.LINK).previewToken());
        scoped(() -> linking.resolveReview(itemId, AssetLinkingService.Resolution.LINK, token, "admin"));
        assertThat(canonicalOf(bigfix)).isEqualTo(canonicalOf(servicenow));
    }

    @Test
    void imagesLinkByDigestAndRepositoriesByNormalizedKey() {
        String digest = "sha256:" + "ab".repeat(32);
        UUID ghcr = asset(AssetType.CONTAINER_IMAGE, "ghcr.io/acme/api@" + digest, "acme/api");
        UUID ecr = asset(AssetType.CONTAINER_IMAGE, "123.dkr.ecr.us-east-1.amazonaws.com/api@" + digest, "api");
        UUID other = asset(AssetType.CONTAINER_IMAGE, "ghcr.io/acme/api@sha256:" + "cd".repeat(32), "acme/api");
        UUID githubRepo = asset(AssetType.APPLICATION, "github:acme/payments", "payments");
        UUID bomRepo = asset(AssetType.APPLICATION, "https://gitlab.com/acme/payments.git", "payments");
        UUID uploadRepo = asset(AssetType.APPLICATION, "git@github.com:acme/payments.git", "payments");

        reconcile();

        assertThat(canonicalOf(ghcr)).isEqualTo(canonicalOf(ecr)).isNotEqualTo(canonicalOf(other));
        assertThat(canonicalOf(githubRepo)).isEqualTo(canonicalOf(uploadRepo)).isNotEqualTo(canonicalOf(bomRepo));
        assertThat(scoped(() -> jdbc.queryForObject("SELECT asset_type FROM canonical_asset WHERE id = ?", String.class, canonicalOf(ghcr))))
                .isEqualTo("CONTAINER_IMAGE");
        assertThat(scoped(() -> jdbc.queryForObject("SELECT asset_type FROM canonical_asset WHERE id = ?", String.class, canonicalOf(githubRepo))))
                .isEqualTo("APPLICATION");
        assertThat(scoped(() -> jdbc.queryForList("SELECT DISTINCT rule FROM asset_link_edge ORDER BY rule", String.class)))
                .containsExactly("I1", "R1");
    }

    @Test
    void aTenantExclusionUnlinksHostsThatSharedTheValue() {
        UUID a = asset(AssetType.HOST, "ci:a", "alpha-host");
        UUID b = asset(AssetType.HOST, "ci:b", "bravo-host");
        observe(a, "servicenow", "alpha-host", "VMWARE-SHARED-42", null, List.of(), List.of());
        observe(b, "sccm", "bravo-host", "vmware-shared-42", null, List.of(), List.of());
        reconcile();
        assertThat(canonicalOf(a)).isEqualTo(canonicalOf(b));

        AssetLinkingService.Exclusion excluded = scoped(() -> linking.addExclusion("serial", " VMware-Shared-42 ", "cloned VMs", "admin"));

        assertThat(excluded.value()).isEqualTo("vmware-shared-42");
        assertThat(canonicalOf(a)).isNotEqualTo(canonicalOf(b));
        assertThat(scoped(() -> jdbc.queryForObject("SELECT count(*) FROM asset_link_event WHERE event_type = 'EXCLUSION_ADDED'", Integer.class)))
                .isEqualTo(1);

        scoped(() -> {
            linking.removeExclusion(excluded.id(), "admin");
            return null;
        });
        assertThat(canonicalOf(a)).isEqualTo(canonicalOf(b));
    }

    @Test
    void eachEvaluationStoresTheDuplicateRatioBaseline() {
        UUID a = asset(AssetType.HOST, "ci:a", "alpha-host");
        UUID b = asset(AssetType.HOST, "ci:b", "bravo-host");
        observe(a, "servicenow", "alpha-host", "SN-1234567", null, List.of(), List.of());
        observe(b, "sccm", "bravo-host", "SN-1234567", null, List.of(), List.of());
        reconcile();
        Map<String, Object> stats = scoped(() -> jdbc.queryForMap("SELECT source_assets, canonical_assets, duplicate_ratio::float8 AS r FROM asset_linking_stats"));
        assertThat(stats).containsEntry("source_assets", 2).containsEntry("canonical_assets", 1).containsEntry("r", 0.5);
    }

    @Test
    void readerSwitchesGroupFindingsAndShareOneTicket() {
        UUID a = asset(AssetType.HOST, "ci:a", "walrus");
        UUID b = asset(AssetType.HOST, "arn:aws:ec2:us-east-1:1:instance/i-0abc123def4567890", "walrus");
        observe(a, "servicenow", "walrus", "SN-77777777", null, List.of(), List.of());
        observe(b, "aws", "walrus", "SN-77777777", null, List.of(), List.of());
        reconcile();

        UUID vulnerability = UUID.randomUUID();
        platformJdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'fixture', 'HIGH', false, now(), now())
                """, vulnerability, "CVE-2099-" + (System.nanoTime() % 100000));
        Instant early = Instant.now().minus(30, ChronoUnit.DAYS);
        Instant late = Instant.now().plus(10, ChronoUnit.DAYS);
        UUID first = finding(a, vulnerability, early, Instant.now().minus(1, ChronoUnit.DAYS), "SNOW-1");
        UUID second = finding(b, vulnerability, Instant.now().minus(2, ChronoUnit.DAYS), late, null);

        assertThat(scoped(() -> reads.readers())).containsEntry(Reader.FINDINGS_GROUPING, false);
        CanonicalReadService.FindingGroupPage perSource = scoped(() -> reads.findingGroups("OPEN", null, null, 0, 50));
        assertThat(perSource.items()).singleElement().satisfies(g -> {
            assertThat(g.sourceFindingCount()).isEqualTo(2);
            assertThat(g.sourceAssetCount()).isEqualTo(2);
            assertThat(g.findingIds()).containsExactly(first, second);
            assertThat(g.dueAt()).isNull();
            assertThat(g.slaBreached()).isFalse();
        });

        scoped(() -> {
            linking.setReader(Reader.SLA, true, "admin");
            linking.setReader(Reader.TICKETS, true, "admin");
            return null;
        });
        CanonicalReadService.FindingGroupPage canonical = scoped(() -> reads.findingGroups("OPEN", "high", null, 0, 50));
        assertThat(canonical.slaCanonical()).isTrue();
        assertThat(canonical.items()).singleElement().satisfies(g -> {
            assertThat(g.slaBreached()).isTrue();
            assertThat(g.firstSeenAt()).isCloseTo(early, org.assertj.core.api.Assertions.within(1, ChronoUnit.SECONDS));
            assertThat(g.tickets()).containsExactly("servicenow:SNOW-1");
        });
        assertThat(scoped(() -> reads.siblingTicket(second))).hasValueSatisfying(t -> assertThat(t.incidentId()).isEqualTo("SNOW-1"));
        assertThat(scoped(() -> reads.siblingTicket(first))).isEmpty();
        assertThat(scoped(() -> jdbc.queryForObject("SELECT count(*) FROM asset_link_event WHERE event_type = 'READER_CHANGED'", Integer.class)))
                .isEqualTo(2);
    }

    private UUID finding(UUID assetId, UUID vulnerability, Instant firstSeen, Instant due, String incident) {
        UUID id = UUID.randomUUID();
        scoped(() -> jdbc.update("""
                INSERT INTO findings (id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, status,
                                      asset_id, vulnerability_id, first_observed_at, due_at, incident_id, incident_provider)
                VALUES (?, now(), now(), 'AUTOMATIC', ?, 'CPE', 7.5, 'OPEN', ?, ?, ?, ?, ?, ?)
                """, id, "F-" + id.toString().substring(0, 8), assetId, vulnerability, Timestamp.from(firstSeen), Timestamp.from(due),
                incident, incident == null ? null : "servicenow"));
        return id;
    }

    @Test
    void mcpEndpointsAndModelsGroupAcrossProviders() {
        UUID aws = artifact("AWS", "gw/target-1/mcp-server/abc", "MCP_SERVER", "AWS_AGENTCORE_MCP_SERVER", "mcp.example.com",
                "{\"endpointHost\":\"MCP.example.com:443\",\"endpointExposure\":\"EXTERNAL_ENDPOINT\"}");
        UUID azure = artifact("AZURE", "/subscriptions/s/agents/a1/mcp-servers/def", "MCP_SERVER", "AZURE_FOUNDRY_MCP_SERVER",
                "mcp.example.com", "{\"endpointHost\":\"mcp.example.com\",\"configuredAuthType\":\"NONE\"}");
        UUID elsewhere = artifact("AZURE", "/subscriptions/s/agents/a2/mcp-servers/ghi", "MCP_SERVER", "AZURE_FOUNDRY_MCP_SERVER",
                "other.example.com", "{\"endpointHost\":\"other.example.com\",\"configuredAuthType\":\"OAUTH\"}");
        UUID model = artifact("AWS", "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-5-sonnet-20240620-v1:0",
                "AI_MODEL", "AWS_BEDROCK_MODEL", "anthropic.claude-3-5-sonnet-20240620-v1:0", "{}");
        UUID agent = artifact("AWS", "arn:aws:bedrock:us-east-1:1:agent/A1", "AI_AGENT", "AWS_BEDROCK_AGENT", "agent",
                "{\"foundationModel\":\"us.anthropic.claude-3-5-sonnet-20240620-v2:0\"}");

        AiArtifactGroupService.Summary first = scoped(aiGroups::reconcile);
        List<AiArtifactGroupService.Group> endpoints = scoped(() -> aiGroups.list("MCP_ENDPOINT"));
        assertThat(endpoints).extracting(AiArtifactGroupService.Group::key)
                .containsExactly("https://mcp.example.com", "https://other.example.com");
        AiArtifactGroupService.Group shared = endpoints.get(0);
        assertThat(shared.memberCount()).isEqualTo(2);
        assertThat(shared.attributes()).containsEntry("unauthenticatedUsages", 1);
        assertThat(scoped(() -> aiGroups.detail(shared.id())).members()).extracting(AiArtifactGroupService.GroupMember::memberId)
                .containsExactlyInAnyOrder(aws, azure);
        AiArtifactGroupService.Group models = scoped(() -> aiGroups.list("MODEL")).get(0);
        assertThat(models.key()).isEqualTo("anthropic/claude-3-5-sonnet-20240620");
        assertThat(models.memberCount()).isEqualTo(1);
        assertThat(models.usedByCount()).isEqualTo(1);
        assertThat(elsewhere).isNotNull();
        assertThat(model).isNotEqualTo(agent);

        // Stable: a second reconcile keeps the same IDs and creates nothing.
        AiArtifactGroupService.Summary second = scoped(aiGroups::reconcile);
        assertThat(second.created()).isZero();
        assertThat(second.groups()).isEqualTo(first.groups());
        assertThat(scoped(() -> aiGroups.list("MCP_ENDPOINT")).get(0).id()).isEqualTo(shared.id());
    }

    @Test
    void declaredResourcesGroupOnDigestButNotOnSourceScopedReferences() {
        UUID sourceA = bomSource();
        UUID sourceB = bomSource();
        declared(sourceA, "MODEL", "DIGEST", "sha256:abc");
        declared(sourceB, "MODEL", "DIGEST", "SHA256:ABC");
        declared(sourceA, "MODEL", "SOURCE_SCOPED_REF", "model-a");
        declared(sourceB, "MODEL", "SOURCE_SCOPED_REF", "model-a");

        scoped(aiGroups::reconcile);

        assertThat(scoped(() -> aiGroups.list("DECLARED_RESOURCE"))).singleElement().satisfies(g -> {
            assertThat(g.memberCount()).isEqualTo(2);
            assertThat(g.attributes()).containsEntry("declaringSources", 2).containsEntry("conflict", false);
        });
    }

    private UUID artifact(String provider, String resourceId, String type, String kind, String name, String attributes) {
        UUID id = UUID.randomUUID();
        scoped(() -> jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id,
                       region, attributes_json, first_observed_at, last_observed_at)
                VALUES (?, ?, ?, ?, ?, ?, 'acct', 'us-east-1', ?::jsonb, now(), now())
                """, id, provider, resourceId, type, kind, name, attributes));
        return id;
    }

    private UUID bomSource() {
        UUID id = UUID.randomUUID();
        scoped(() -> jdbc.update("INSERT INTO bom_sources (id, tenant_id, bom_type) VALUES (?, ?, 'AI_BOM')", id, tenant.getId()));
        return id;
    }

    private void declared(UUID source, String kind, String identityKind, String value) {
        scoped(() -> jdbc.update("""
                INSERT INTO ai_bom_declared_resources (id, tenant_id, source_id, bom_id, resource_kind, name, identity_kind, identity_value)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, UUID.randomUUID(), tenant.getId(), source, UUID.randomUUID(), kind, value, identityKind, value));
    }
}
