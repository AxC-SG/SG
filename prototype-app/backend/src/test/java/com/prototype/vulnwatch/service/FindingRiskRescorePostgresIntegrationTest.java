package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.RiskPolicyRequest;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.ownership.FindingSubjectAdapterRegistry;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Phase 3 step 4: every change that feeds Risk queues RISK_RESCORE for the affected open findings (tenant V100 triggers,
 * the configuration save and the hourly sweep), the queue worker rescores them, and unrelated writes queue nothing.
 */
@PostgresIntegrationTest
class FindingRiskRescorePostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_risk_rescore");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TeamNamespaceService teams;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private FindingSubjectAdapterRegistry findingSubjects;
    @Autowired private RiskPolicyService riskPolicies;
    @Autowired private FindingRiskRescoreService rescorer;
    @Autowired private FindingDeltaQueueService deltaQueue;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;

    @BeforeEach
    void setUp() {
        String slug = "rescore-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        enter();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void configurationSaveQueuesEveryOpenFindingAndTheWorkerRescoresThem() {
        UUID open = cveFinding(host("MEDIUM"), "HIGH", false);
        UUID resolved = cveFinding(host("MEDIUM"), "HIGH", false);
        jdbc.update("UPDATE findings SET status = 'RESOLVED' WHERE id = ?", resolved);

        riskPolicies.update(tenant, request("""
                [{"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"HIGH","points":7}]}]"""));
        enter();

        assertThat(pending(open)).isEqualTo(List.of("findings-score-config"));
        assertThat(pending(resolved)).isEmpty();
        drain();
        assertThat(riskScore(open)).isEqualTo(7.0);
        assertThat(riskScore(resolved)).as("closed findings keep their last Risk").isZero();
        assertThat(pending(open)).isEmpty();
    }

    @Test
    void assetCriticalityChangeQueuesItsFindingsAndOtherAssetWritesDoNot() {
        UUID asset = host("MEDIUM");
        UUID finding = cveFinding(asset, "HIGH", false);

        jdbc.update("UPDATE assets SET name = 'renamed' WHERE id = ?", asset);
        assertThat(pending(finding)).as("bookkeeping update").isEmpty();

        jdbc.update("UPDATE assets SET business_criticality = 'CRITICAL' WHERE id = ?", asset);
        assertThat(pending(finding)).isEqualTo(List.of("asset-changed"));
        drain();
        // Default configuration: HIGH 3 + business criticality CRITICAL 1.
        assertThat(riskScore(finding)).isEqualTo(4.0);
    }

    @Test
    void aiBomLinkAddedAndRetiredQueuesTheCveFinding() {
        UUID artifact = artifact();
        hostFact(artifact, "network.internet_reachability_verified", Instant.now().plusSeconds(900));
        UUID finding = cveFinding(host("MEDIUM"), "HIGH", false);
        drainAll();

        UUID link = aiBomLink(finding, artifact);
        assertThat(pending(finding)).isEqualTo(List.of("ai-bom-link"));
        drain();
        assertThat(riskScore(finding)).as("HIGH 3 + internet-facing 2").isEqualTo(5.0);

        jdbc.update("UPDATE ai_bom_resource_vulnerability_links SET status = 'RETIRED' WHERE id = ?", link);
        assertThat(pending(finding)).isEqualTo(List.of("ai-bom-link"));
        drain();
        assertThat(riskScore(finding)).isEqualTo(3.0);
    }

    @Test
    void hostContextFactAndScopeCompletionQueueTheArtifactsFindings() {
        UUID artifact = artifact();
        UUID finding = aiPostureFinding(artifact, "HIGH");

        hostFact(artifact, "impact.secret_or_consequential_access_confirmed", Instant.now().plusSeconds(900));
        assertThat(pending(finding)).isEqualTo(List.of("ai-grid-host-fact"));
        drain();
        assertThat(riskScore(finding)).as("rule severity HIGH 3 + secret 1.5").isEqualTo(4.5);
        assertThat(jdbc.queryForObject("SELECT risk_context_valid_until IS NOT NULL FROM findings WHERE id = ?",
                Boolean.class, finding)).isTrue();

        completeScope(artifact, "network.public_access_configured");
        assertThat(pending(finding)).isEqualTo(List.of("ai-grid-scope"));
        drain();
        assertThat(riskScore(finding)).as("+ internet-facing 2").isEqualTo(6.5);
    }

    @Test
    void validatedExposurePathQueuesFindingsOfEveryArtifactOnIt() {
        UUID root = artifact();
        UUID entry = artifact();
        UUID posture = aiPostureFinding(entry, "MEDIUM");
        UUID unrelated = aiPostureFinding(artifact(), "MEDIUM");
        drainAll();

        UUID path = path(root);
        association(path, entry);
        assertThat(pending(posture)).isEqualTo(List.of("ai-grid-exposure"));
        assertThat(pending(unrelated)).isEmpty();
        drain();
        assertThat(riskScore(posture)).as("MEDIUM 2 + exposure path 2").isEqualTo(4.0);

        jdbc.update("UPDATE ai_grid_exposure_paths SET status = 'CLOSED', state = 'CLOSED' WHERE id = ?", path);
        assertThat(pending(posture)).isEqualTo(List.of("ai-grid-exposure"));
        drain();
        assertThat(riskScore(posture)).isEqualTo(2.0);
    }

    @Test
    void ownerLinkTeamRenameAndSeverityOverrideQueueTheFinding() {
        UUID team = teams.createTeam("Payments", null, null, "admin").id();
        UUID asset = host("MEDIUM");
        claims.recordClaim(new ClaimRequest(inventory.subjectForAsset(asset).orElseThrow(), team, null, "SERVICENOW",
                "SERVICENOW", null, "servicenow:cmdb_ci:ci-" + asset + ":support_group", "v1", "servicenow-cmdb-1",
                Instant.now(), null, null, null, "test"));
        enter();
        UUID finding = cveFinding(asset, "HIGH", false);
        findingSubjects.subjectForFinding(finding);
        enter();
        assertThat(pending(finding)).as("linked to its ownership subject").isEqualTo(List.of("finding-changed"));
        drainAll();

        jdbc.update("UPDATE team SET name = 'Payments Platform' WHERE id = ?", team);
        assertThat(pending(finding)).isEqualTo(List.of("team-renamed"));
        drainAll();

        jdbc.update("UPDATE findings SET severity_override = 'CRITICAL' WHERE id = ?", finding);
        assertThat(pending(finding)).isEqualTo(List.of("finding-changed"));
        drain();
        assertThat(riskScore(finding)).isEqualTo(4.0);
    }

    @Test
    void systemRevisionChangeQueuesItsPolicyFindings() {
        UUID system = UUID.randomUUID();
        jdbc.update("INSERT INTO ai_grid_systems (id, tenant_id, stable_key, name, status, current_revision) "
                + "VALUES (?, ?, ?, 'System', 'ACTIVE', 1)", system, tenant.getId(), system.toString().substring(0, 32));
        UUID finding = aiFinding("AI_POSTURE", "LOW");
        jdbc.update("INSERT INTO finding_subjects (id, tenant_id, finding_id, subject_type, subject_id, subject_role) "
                + "VALUES (gen_random_uuid(), ?, ?, 'AI_SYSTEM', ?, 'PRIMARY')", tenant.getId(), finding, system);

        jdbc.update("UPDATE ai_grid_systems SET current_revision = 2 WHERE id = ?", system);

        assertThat(pending(finding)).isEqualTo(List.of("ai-grid-system"));
    }

    @Test
    void sweepQueuesExpiredContextOldConfigurationAndUnscoredFindingsOnly() {
        UUID expired = cveFinding(host("MEDIUM"), "HIGH", false);
        UUID oldVersion = cveFinding(host("MEDIUM"), "HIGH", false);
        UUID current = cveFinding(host("MEDIUM"), "HIGH", false);
        UUID unscored = cveFinding(host("MEDIUM"), "HIGH", false);
        int version = riskPolicies.getOrCreate(tenant).getFindingsScoreVersion();
        enter();
        jdbc.update("UPDATE findings SET risk_scored_at = now(), risk_config_version = ? WHERE id IN (?, ?, ?)",
                version, expired, oldVersion, current);
        jdbc.update("UPDATE findings SET risk_context_valid_until = ? WHERE id = ?",
                Timestamp.from(Instant.now().minusSeconds(60)), expired);
        jdbc.update("UPDATE findings SET risk_context_valid_until = ? WHERE id = ?",
                Timestamp.from(Instant.now().plusSeconds(3_600)), current);
        jdbc.update("UPDATE findings SET risk_config_version = ? WHERE id = ?", version - 1, oldVersion);

        int queued = rescorer.sweepTenant(tenant);
        enter();

        assertThat(queued).isEqualTo(3);
        assertThat(pending(expired)).isEqualTo(List.of("risk-sweep"));
        assertThat(pending(oldVersion)).isEqualTo(List.of("risk-sweep"));
        assertThat(pending(unscored)).isEqualTo(List.of("risk-sweep"));
        assertThat(pending(current)).isEmpty();
    }

    @Test
    void repeatedTriggersCoalesceIntoOnePendingEntry() {
        UUID asset = host("MEDIUM");
        UUID finding = cveFinding(asset, "HIGH", false);
        jdbc.update("UPDATE assets SET business_criticality = 'HIGH' WHERE id = ?", asset);
        jdbc.update("UPDATE assets SET environment = 'prod' WHERE id = ?", asset);
        jdbc.update("UPDATE findings SET severity_override = 'LOW' WHERE id = ?", finding);
        assertThat(pending(finding)).hasSize(1);
    }

    // ── fixtures ──────────────────────────────────────────────────────────────

    private List<String> pending(UUID findingId) {
        return jdbc.queryForList("SELECT source_tag FROM finding_delta_queue WHERE event_type = 'RISK_RESCORE' "
                + "AND status = 'PENDING' AND component_id = ?", String.class, findingId);
    }

    private void drain() {
        for (int i = 0; i < 5; i++) deltaQueue.processPendingDeltas();
        enter();
    }

    /** Drains and clears every pending entry, so the next assertion sees only what its own change queued. */
    private void drainAll() {
        drain();
        jdbc.update("DELETE FROM finding_delta_queue WHERE status = 'PENDING'");
    }

    private double riskScore(UUID id) {
        return jdbc.queryForObject("SELECT risk_score FROM findings WHERE id = ?", Double.class, id);
    }

    private static RiskPolicyRequest request(String config) {
        return new RiskPolicyRequest(null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, config, null, null, null);
    }

    private UUID host(String criticality) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) "
                + "VALUES (?, ?, now(), ?, ?, 'ACTIVE', 'HOST')", id, criticality, "host-" + id, "host-" + id);
        return id;
    }

    private UUID cveFinding(UUID asset, String severity, boolean kev) {
        UUID vulnerability = UUID.randomUUID();
        String cve = "CVE-2026-" + (10000 + (int) (Math.random() * 89999));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Rescore fixture', ?, ?, now(), now())""", vulnerability, cve, severity, kev));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerability_intel_observations (id, vulnerability_id, source_system, source_record_id,
                    severity, in_kev, observed_at, last_seen_at, created_at, updated_at)
                VALUES (gen_random_uuid(), ?, 'NVD', ?, ?, ?, now(), now(), now(), now())""", vulnerability, cve, severity, kev));
        enter();
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                    risk_score, confidence_score, status, finding_kind, vulnerability_id, asset_id, first_observed_at)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 0, 0.9, 'OPEN', 'VULNERABILITY', ?, ?, now())""",
                id, tenant.getId(), "Q-" + id.toString().substring(0, 8), vulnerability, asset);
        return id;
    }

    private UUID aiFinding(String kind, String severity) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                    risk_score, confidence_score, status, finding_kind, fingerprint, workflow_class, title,
                    severity_override, first_observed_at)
                VALUES (?, ?, now(), now(), 'AI_SECURITY', ?, 'ai-grid-policy', 0, 1.0, 'OPEN', ?, ?, 'POSTURE_FINDING',
                    'AI finding', ?, now())""", id, tenant.getId(), "QA-" + id.toString().substring(0, 8), kind,
                String.format("%064x", Math.abs((long) id.hashCode())), severity);
        return id;
    }

    private UUID aiPostureFinding(UUID artifact, String severity) {
        UUID id = aiFinding("AI_POSTURE", severity);
        jdbc.update("INSERT INTO finding_subjects (id, tenant_id, finding_id, subject_type, subject_id, subject_role) "
                + "VALUES (gen_random_uuid(), ?, ?, 'ARTIFACT', ?, 'PRIMARY')", tenant.getId(), id, artifact);
        return id;
    }

    private UUID artifact() {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, tenant_id, provider, provider_resource_id, artifact_type, native_kind,
                    name, account_id, region, first_observed_at, last_observed_at)
                VALUES (?, ?, 'AWS', ?, 'AI_AGENT', 'AWS_BEDROCK_AGENT', 'artifact', '123456789012', 'us-east-1', now(), now())""",
                id, tenant.getId(), id.toString());
        return id;
    }

    private void hostFact(UUID artifact, String key, Instant validUntil) {
        jdbc.update("""
                INSERT INTO ai_grid_host_context_facts (id, tenant_id, artifact_id, fact_key, value_type, value_json, state,
                    provenance, evidence_class, source_port, evidence_reference, observed_at, valid_from, valid_until,
                    confidence_method, confidence_method_version, confidence, producer_id)
                VALUES (gen_random_uuid(), ?, ?, ?, 'BOOLEAN', 'true'::jsonb, 'KNOWN', 'VERIFIED', 'GRAPH_ANALYSIS',
                    'REACHABILITY', 'test', now() - interval '1 minute', now() - interval '1 minute', ?, 'TEST', '1.0.0',
                    0.9, 'SCOUT_REACHABILITY_GRAPH')""", tenant.getId(), artifact, key, Timestamp.from(validUntil));
    }

    /** Writes a snapshot with one true configuration fact, then completes its scope (the trigger point). */
    private void completeScope(UUID artifact, String factKey) {
        UUID run = UUID.randomUUID();
        UUID body = UUID.randomUUID();
        UUID manifest = UUID.randomUUID();
        String scope = "AWS:" + artifact;
        jdbc.update("INSERT INTO ai_grid_snapshot_bodies (id, tenant_id, content_hash, byte_size, redaction_profile, "
                + "content_json) VALUES (?, ?, ?, 128, 'STATIC_METADATA_V1', '{}'::jsonb)", body, tenant.getId(), body.toString());
        jdbc.update("INSERT INTO ai_grid_snapshot_manifests (id, tenant_id, run_id, artifact_id, scope_key, body_id, "
                + "schema_version, observed_at) VALUES (?, ?, ?, ?, ?, ?, '1.0.0', now())",
                manifest, tenant.getId(), run, artifact, scope, body);
        jdbc.update("""
                INSERT INTO ai_grid_facts (id, tenant_id, run_id, artifact_id, snapshot_manifest_id, fact_key, value_type,
                    value_json, state, provenance, evidence_class, source, observed_at, fact_schema_version)
                VALUES (gen_random_uuid(), ?, ?, ?, ?, ?, 'BOOLEAN', 'true'::jsonb, 'KNOWN', 'PROVIDER_OBSERVED',
                    'CONFIGURATION', 'test', now(), '1.0.0')""", tenant.getId(), run, artifact, manifest, factKey);
        UUID scopeRow = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_snapshot_scopes (id, tenant_id, run_id, provider, account_id, region,
                    resource_family, scope_key, status, started_at)
                VALUES (?, ?, ?, 'AWS', '123456789012', 'us-east-1', 'AWS_BEDROCK_AGENT', ?, 'RUNNING', now())""",
                scopeRow, tenant.getId(), run, scope);
        jdbc.update("UPDATE ai_security_snapshot_scopes SET status = 'COMPLETE', completed_at = now() WHERE id = ?", scopeRow);
    }

    private UUID path(UUID root) {
        UUID id = UUID.randomUUID();
        String fp = String.format("%064x", Math.abs((long) id.hashCode()));
        jdbc.update("""
                INSERT INTO ai_grid_exposure_paths (id, tenant_id, fingerprint, correlation_id, correlation_version,
                    root_cause_artifact_id, canonical_path_signature, state, status, severity, title, impact, root_cause,
                    breakpoint, confidence_method, confidence_method_version, confidence, first_observed_at,
                    last_observed_at, last_complete_run_id)
                VALUES (?, ?, ?, 'R2_TEST', '1.0.0', ?, ?, 'VALIDATED_EXPOSURE', 'OPEN', 'HIGH', 'Exposure', 'impact',
                    'cause', 'breakpoint', 'TEST', '1.0.0', 0.9, now(), now(), gen_random_uuid())""",
                id, tenant.getId(), fp, root, fp);
        return id;
    }

    private void association(UUID path, UUID artifact) {
        jdbc.update("INSERT INTO ai_grid_exposure_associations (id, tenant_id, exposure_path_id, artifact_id, "
                + "association_role) VALUES (gen_random_uuid(), ?, ?, ?, 'ENTRY_POINT')", tenant.getId(), path, artifact);
    }

    private UUID aiBomLink(UUID finding, UUID artifact) {
        UUID source = UUID.randomUUID();
        UUID resource = UUID.randomUUID();
        UUID link = UUID.randomUUID();
        jdbc.update("INSERT INTO bom_sources (id, tenant_id, bom_type) VALUES (?, ?, 'AIBOM')", source, tenant.getId());
        jdbc.update("""
                INSERT INTO ai_bom_declared_resources (id, tenant_id, source_id, bom_id, resource_kind, name, identity_kind,
                    identity_value, deployment_state, linked_artifact_id, link_method)
                VALUES (?, ?, ?, gen_random_uuid(), 'MODEL', 'model', 'DIGEST', ?, 'LINKED', ?, 'DIGEST_MATCH')""",
                resource, tenant.getId(), source, "sha256:" + resource, artifact);
        jdbc.update("INSERT INTO ai_bom_resource_vulnerability_links (id, tenant_id, declared_resource_id, finding_id, "
                + "status) VALUES (?, ?, ?, ?, 'ACTIVE')", link, tenant.getId(), resource, finding);
        return link;
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
