package com.prototype.vulnwatch.aisecurity.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.RiskPolicyPresets;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.FindingsScoreService;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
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
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Phase 3 step 2: the AI context a finding gets through each link, and the facts that count. Seeds AI Grid rows
 * directly (no discovery run) and resolves through {@link FindingRiskContext}.
 */
@PostgresIntegrationTest
class FindingRiskContextPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_risk_context");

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
    @Autowired private FindingRepository findings;
    @Autowired private FindingRiskContext context;
    @Autowired private FindingsScoreService scores;
    @Autowired private TransactionTemplate transactions;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private final Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);

    @BeforeEach
    void setUp() {
        String slug = "risk-" + UUID.randomUUID().toString().substring(0, 8);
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
    void aiPolicyViolationOnArtifactUsesCurrentConfigurationAndValidatingFacts() {
        UUID artifact = artifact("gateway");
        snapshot(artifact, now.minusSeconds(300), Map.of(
                "network.public_access_configured", "true",
                "data.sensitivity_confirmed", "true"));
        Instant secretUntil = now.plusSeconds(1_800);
        hostFact(artifact, "impact.secret_or_consequential_access_confirmed", "true", "KNOWN", "GRAPH_ANALYSIS",
                now.minusSeconds(60), secretUntil);
        String[] policy = policyWithFrameworks();
        UUID finding = aiFinding("AI_POSTURE", "HIGH", policy[0], policy[1]);
        subject(finding, "ARTIFACT", artifact, "PRIMARY");

        FindingRiskContext.Resolved resolved = resolve(finding);

        Map<String, Object> attrs = resolved.attributes().asMap();
        assertThat(resolved.artifactIds()).containsExactly(artifact);
        assertThat(attrs).containsEntry("AI_CONTEXT.publicAccessConfigured", true)
                .containsEntry("AI_CONTEXT.sensitiveData", true)
                .containsEntry("AI_CONTEXT.secretAccess", true)
                .containsEntry("ASSET.internetFacing", true)
                .containsEntry("FINDING.kind", "AI_POSTURE")
                .containsEntry("FINDING.ruleSeverity", "HIGH")
                .doesNotContainKeys("AI_CONTEXT.internetReachable", "AI_CONTEXT.onValidatedExposurePath",
                        "VULNERABILITY.severity");
        assertThat((List<?>) attrs.get("FINDING.framework")).isNotEmpty();
        assertThat(resolved.contextValidUntil()).as("the secret fact expires first").isEqualTo(secretUntil);
        // HIGH 3 + internet-facing 2 + secret 1.5 + sensitive 1.5
        assertThat(scores.score(RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON, resolved.attributes()).score())
                .isEqualTo(8.0);
    }

    @Test
    void policyWhoseFrameworkMappingsAreAnObjectGetsNoFrameworksInsteadOfFailing() {
        String[] seeded = policyWithFrameworks();
        String draftVersion = "9.9." + (int) (Math.random() * 100_000);
        UUID finding = aiFinding("AI_POSTURE", "HIGH", seeded[0], draftVersion);
        // Regression: mappings stored as a JSON object made the framework lookup throw, which failed the whole policy
        // evaluation. Published versions are immutable, so a DRAFT copy carries the object; the transaction rolls back.
        FindingRiskContext.Resolved resolved = transactions.execute(status -> {
            TenantContext.runAsPlatform(() -> jdbc.update("""
                    INSERT INTO platform.ai_grid_policy_versions
                    SELECT (jsonb_populate_record(p, jsonb_build_object('version', ?::text, 'lifecycle', 'DRAFT',
                            'framework_mappings_json', '{"legacy":true}'::jsonb))).*
                      FROM platform.ai_grid_policy_versions p WHERE p.policy_id = ? AND p.version = ?""",
                    draftVersion, seeded[0], seeded[1]));
            enter();
            FindingRiskContext.Resolved result = context.resolve(findings.findById(finding).orElseThrow(), now);
            status.setRollbackOnly();
            return result;
        });
        assertThat(resolved.attributes().asMap()).doesNotContainKey("FINDING.framework")
                .containsEntry("FINDING.ruleSeverity", "HIGH");
    }

    @Test
    void aiPolicyViolationOnSystemUsesItsAcceptedMembers() {
        UUID agent = artifact("agent");
        UUID store = artifact("store");
        UUID rejected = artifact("rejected");
        snapshot(agent, now.minusSeconds(60), Map.of("network.public_access_configured", "false"));
        snapshot(store, now.minusSeconds(60), Map.of("data.vector_store_public_network_access", "true"));
        snapshot(rejected, now.minusSeconds(60), Map.of("identity.can_elevate_access", "true"));
        UUID system = system(Map.of(agent, "ACCEPTED", store, "ACCEPTED", rejected, "REJECTED"));
        UUID finding = aiFinding("AI_POSTURE", "MEDIUM", null, null);
        subject(finding, "AI_SYSTEM", system, "PRIMARY");

        FindingRiskContext.Resolved resolved = resolve(finding);

        assertThat(resolved.artifactIds()).containsExactlyInAnyOrder(agent, store);
        assertThat(resolved.attributes().asMap()).containsEntry("AI_CONTEXT.publicAccessConfigured", true)
                .doesNotContainKey("AI_CONTEXT.privilegedIdentity");
    }

    @Test
    void exposureFindingIsOnItsPathAndUsesEveryPathArtifact() {
        UUID entry = artifact("entry");
        UUID root = artifact("root");
        hostFact(entry, "network.internet_reachability_verified", "true", "KNOWN", "GRAPH_ANALYSIS",
                now.minusSeconds(30), now.plusSeconds(900));
        snapshot(root, now.minusSeconds(30), Map.of("identity.high_impact_wildcard_permission", "true"));
        UUID finding = aiFinding("AI_EXPOSURE", "CRITICAL", "R2_TEST", "1.0.0");
        UUID path = path(root, finding, "CRITICAL", "VALIDATED_EXPOSURE", "OPEN");
        association(path, entry, "ENTRY_POINT");

        FindingRiskContext.Resolved resolved = resolve(finding);

        assertThat(resolved.artifactIds()).containsExactlyInAnyOrder(entry, root);
        assertThat(resolved.attributes().asMap()).containsEntry("AI_CONTEXT.onValidatedExposurePath", true)
                .containsEntry("AI_CONTEXT.exposurePathSeverity", "CRITICAL")
                .containsEntry("AI_CONTEXT.internetReachable", true)
                .containsEntry("AI_CONTEXT.privilegedIdentity", true)
                .containsEntry("FINDING.ruleSeverity", "CRITICAL");
        // CRITICAL 4 + internet-facing 2 + exposure path 2 + privileged identity 1
        assertThat(scores.score(RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON, resolved.attributes()).score())
                .isEqualTo(9.0);
    }

    @Test
    void cveOnLinkedAiBomResourceGetsItsArtifactContextAndResolvedOwner() {
        UUID team = teams.createTeam("Payments", null, null, "admin").id();
        UUID artifact = artifact("model-endpoint");
        hostFact(artifact, "network.internet_reachability_verified", "true", "KNOWN", "GRAPH_ANALYSIS",
                now.minusSeconds(30), now.plusSeconds(900));
        UUID otherPath = path(artifact, null, "HIGH", "VALIDATED_EXPOSURE", "OPEN");
        path(artifact, null, "CRITICAL", "EXPOSURE_HYPOTHESIS", "OPEN");
        UUID finding = cveFinding(ownedHost(team), true);
        aiBomLink(finding, artifact, "LINKED", "ACTIVE");

        FindingRiskContext.Resolved resolved = resolve(finding);

        assertThat(otherPath).isNotNull();
        assertThat(resolved.artifactIds()).containsExactly(artifact);
        assertThat(resolved.attributes().asMap()).containsEntry("AI_CONTEXT.internetReachable", true)
                .containsEntry("AI_CONTEXT.onValidatedExposurePath", true)
                .containsEntry("AI_CONTEXT.exposurePathSeverity", "HIGH")
                .containsEntry("ASSET.owner", "Payments")
                .containsEntry("VULNERABILITY.isInKev", true)
                .doesNotContainKey("FINDING.ruleSeverity");
        // HIGH 3 + KEV 3 + internet-facing 2 + exposure path 2 → capped at 10
        assertThat(scores.score(RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON, resolved.attributes()).score())
                .isEqualTo(10.0);
    }

    @Test
    void cveWithoutLinkOrWithUnverifiedOrRetiredLinkGetsNoAiContext() {
        UUID artifact = artifact("unlinked");
        snapshot(artifact, now.minusSeconds(60), Map.of("network.public_access_configured", "true"));
        UUID plain = cveFinding(host(), false);
        UUID unverified = cveFinding(host(), false);
        aiBomLink(unverified, artifact, "UNVERIFIED", "ACTIVE");
        UUID retired = cveFinding(host(), false);
        aiBomLink(retired, artifact, "LINKED", "RETIRED");

        for (UUID finding : List.of(plain, unverified, retired)) {
            FindingRiskContext.Resolved resolved = resolve(finding);
            assertThat(resolved.artifactIds()).isEmpty();
            assertThat(resolved.contextValidUntil()).isNull();
            assertThat(resolved.attributes().asMap().keySet()).noneMatch(key -> key.startsWith("AI_CONTEXT."))
                    .doesNotContain("ASSET.internetFacing", "ASSET.owner");
            assertThat(scores.score(RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON, resolved.attributes())
                    .score()).isEqualTo(3.0);
        }
    }

    @Test
    void staleExpiredUnknownAndUngovernedFactsAreIgnored() {
        UUID artifact = artifact("stale");
        // Configuration fact older than its 24-hour maximum age.
        snapshot(artifact, now.minusSeconds(90_000), Map.of("network.public_access_configured", "true"));
        // Validating facts: past valid_until, not KNOWN, older than the one-hour maximum age, configuration proxy.
        hostFact(artifact, "network.internet_reachability_verified", "true", "KNOWN", "GRAPH_ANALYSIS",
                now.minusSeconds(600), now.minusSeconds(1));
        hostFact(artifact, "impact.secret_or_consequential_access_confirmed", "true", "STALE", "GRAPH_ANALYSIS",
                now.minusSeconds(60), now.plusSeconds(600));
        hostFact(artifact, "data.sensitive_access_confirmed", "true", "KNOWN", "DSPM",
                now.minusSeconds(3_700), now.plusSeconds(600));
        hostFact(artifact, "agent.autonomous_execution_verified", "true", "KNOWN", "CONFIGURATION",
                now.minusSeconds(60), now.plusSeconds(600));
        // A newer UNKNOWN observation replaces an older KNOWN one.
        hostFact(artifact, "identity.effective_excessive_privilege_derived", "true", "KNOWN", "GRAPH_ANALYSIS",
                now.minusSeconds(120), now.plusSeconds(600));
        hostFact(artifact, "identity.effective_excessive_privilege_derived", "true", "UNKNOWN", "GRAPH_ANALYSIS",
                now.minusSeconds(30), now.plusSeconds(600));
        UUID finding = aiFinding("AI_POSTURE", "LOW", null, null);
        subject(finding, "ARTIFACT", artifact, "PRIMARY");

        FindingRiskContext.Resolved resolved = resolve(finding);

        assertThat(resolved.artifactIds()).containsExactly(artifact);
        assertThat(resolved.attributes().asMap().keySet()).noneMatch(key -> key.startsWith("AI_CONTEXT."))
                .doesNotContain("ASSET.internetFacing");
        assertThat(resolved.contextValidUntil()).isNull();
        assertThat(scores.score(RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON, resolved.attributes()).score())
                .isEqualTo(1.0);
    }

    // ── fixtures ──────────────────────────────────────────────────────────────

    private FindingRiskContext.Resolved resolve(UUID findingId) {
        return transactions.execute(status -> context.resolve(findings.findById(findingId).orElseThrow(), now));
    }

    private UUID artifact(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, tenant_id, provider, provider_resource_id, artifact_type, native_kind,
                    name, account_id, region, first_observed_at, last_observed_at)
                VALUES (?, ?, 'AWS', ?, 'AI_AGENT', 'AWS_BEDROCK_AGENT', ?, '123456789012', 'us-east-1', now(), now())""",
                id, tenant.getId(), id.toString(), name);
        return id;
    }

    /** One complete scope per artifact, so each artifact's snapshot is its scope's head. */
    private void snapshot(UUID artifact, Instant observed, Map<String, String> booleanFacts) {
        UUID run = UUID.randomUUID();
        UUID body = UUID.randomUUID();
        UUID manifest = UUID.randomUUID();
        String scope = "AWS:" + artifact;
        Timestamp at = Timestamp.from(observed);
        jdbc.update("""
                INSERT INTO ai_grid_snapshot_bodies (id, tenant_id, content_hash, byte_size, redaction_profile, content_json)
                VALUES (?, ?, ?, 128, 'STATIC_METADATA_V1', '{}'::jsonb)""", body, tenant.getId(), body.toString());
        jdbc.update("""
                INSERT INTO ai_grid_snapshot_manifests (id, tenant_id, run_id, artifact_id, scope_key, body_id, schema_version,
                    observed_at) VALUES (?, ?, ?, ?, ?, ?, '1.0.0', ?)""", manifest, tenant.getId(), run, artifact, scope,
                body, at);
        jdbc.update("""
                INSERT INTO ai_security_snapshot_scopes (id, tenant_id, run_id, provider, account_id, region,
                    resource_family, scope_key, status, started_at, completed_at)
                VALUES (gen_random_uuid(), ?, ?, 'AWS', '123456789012', 'us-east-1', 'AWS_BEDROCK_AGENT', ?, 'COMPLETE', ?, ?)""",
                tenant.getId(), run, scope, at, at);
        booleanFacts.forEach((key, value) -> jdbc.update("""
                INSERT INTO ai_grid_facts (id, tenant_id, run_id, artifact_id, snapshot_manifest_id, fact_key, value_type,
                    value_json, state, provenance, evidence_class, source, observed_at, fact_schema_version)
                VALUES (gen_random_uuid(), ?, ?, ?, ?, ?, 'BOOLEAN', cast(? as jsonb), 'KNOWN', 'PROVIDER_OBSERVED',
                    'CONFIGURATION', 'test', ?, '1.0.0')""", tenant.getId(), run, artifact, manifest, key, value, at));
    }

    private void hostFact(UUID artifact, String key, String value, String state, String evidenceClass,
                          Instant observed, Instant validUntil) {
        jdbc.update("""
                INSERT INTO ai_grid_host_context_facts (id, tenant_id, artifact_id, fact_key, value_type, value_json, state,
                    provenance, evidence_class, source_port, evidence_reference, observed_at, valid_from, valid_until,
                    confidence_method, confidence_method_version, confidence, producer_id)
                VALUES (gen_random_uuid(), ?, ?, ?, 'BOOLEAN', cast(? as jsonb), ?, 'VERIFIED', ?, 'REACHABILITY',
                    'test-evidence', ?, ?, ?, 'TEST', '1.0.0', 0.9, 'SCOUT_REACHABILITY_GRAPH')""",
                tenant.getId(), artifact, key, value, state, evidenceClass, Timestamp.from(observed),
                Timestamp.from(observed), validUntil == null ? null : Timestamp.from(validUntil));
    }

    private UUID system(Map<UUID, String> members) {
        UUID system = UUID.randomUUID();
        UUID revision = UUID.randomUUID();
        jdbc.update("INSERT INTO ai_grid_systems (id, tenant_id, stable_key, name, status, current_revision) "
                + "VALUES (?, ?, ?, 'System', 'ACTIVE', 1)", system, tenant.getId(), system.toString().substring(0, 32));
        jdbc.update("INSERT INTO ai_grid_system_revisions (id, tenant_id, system_id, revision, membership_hash, source, "
                + "rationale) VALUES (?, ?, ?, 1, 'hash', 'DISCOVERY', 'test')", revision, tenant.getId(), system);
        members.forEach((artifact, state) -> jdbc.update("""
                INSERT INTO ai_grid_system_memberships (id, tenant_id, system_revision_id, artifact_id, membership_state,
                    confidence_method, confidence_method_version, confidence)
                VALUES (gen_random_uuid(), ?, ?, ?, ?, 'TEST', '1.0.0', 0.95)""", tenant.getId(), revision, artifact, state));
        return system;
    }

    private UUID aiFinding(String kind, String severity, String policyId, String policyVersion) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                    risk_score, confidence_score, status, finding_kind, fingerprint, workflow_class, title,
                    severity_override, policy_id, policy_version)
                VALUES (?, ?, now(), now(), 'AI_SECURITY', ?, 'ai-grid-policy', 0, 1.0, 'OPEN', ?, ?, 'POSTURE_FINDING',
                    'AI finding', ?, ?, ?)""", id, tenant.getId(), "AI-" + id.toString().substring(0, 8), kind,
                String.format("%064x", Math.abs((long) id.hashCode())), severity, policyId, policyVersion);
        return id;
    }

    private void subject(UUID finding, String type, UUID subject, String role) {
        jdbc.update("INSERT INTO finding_subjects (id, tenant_id, finding_id, subject_type, subject_id, subject_role) "
                + "VALUES (gen_random_uuid(), ?, ?, ?, ?, ?)", tenant.getId(), finding, type, subject, role);
    }

    private UUID path(UUID root, UUID finding, String severity, String state, String status) {
        UUID id = UUID.randomUUID();
        String fp = String.format("%064x", Math.abs((long) id.hashCode()));
        jdbc.update("""
                INSERT INTO ai_grid_exposure_paths (id, tenant_id, fingerprint, correlation_id, correlation_version,
                    root_cause_artifact_id, canonical_path_signature, state, status, severity, title, impact, root_cause,
                    breakpoint, confidence_method, confidence_method_version, confidence, first_observed_at,
                    last_observed_at, last_complete_run_id, finding_id)
                VALUES (?, ?, ?, 'R2_TEST', '1.0.0', ?, ?, ?, ?, ?, 'Exposure', 'impact', 'cause', 'breakpoint', 'TEST',
                    '1.0.0', 0.9, now(), now(), gen_random_uuid(), ?)""",
                id, tenant.getId(), fp, root, fp, state, status, severity, finding);
        return id;
    }

    private void association(UUID path, UUID artifact, String role) {
        jdbc.update("INSERT INTO ai_grid_exposure_associations (id, tenant_id, exposure_path_id, artifact_id, "
                + "association_role) VALUES (gen_random_uuid(), ?, ?, ?, ?)", tenant.getId(), path, artifact, role);
    }

    private UUID host() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) "
                + "VALUES (?, 'LOW', now(), ?, ?, 'ACTIVE', 'HOST')", id, "host-" + id, "host-" + id);
        inventory.subjectForAsset(id).orElseThrow();
        return id;
    }

    private UUID ownedHost(UUID team) {
        UUID id = host();
        claims.recordClaim(new ClaimRequest(inventory.subjectForAsset(id).orElseThrow(), team, null, "SERVICENOW",
                "SERVICENOW", null, "servicenow:cmdb_ci:ci-" + id + ":support_group", "v1", "servicenow-cmdb-1",
                Instant.now(), null, null, null, "test"));
        return id;
    }

    private UUID cveFinding(UUID asset, boolean kev) {
        UUID vulnerability = UUID.randomUUID();
        String cve = "CVE-2026-" + (10000 + (int) (Math.random() * 89999));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Risk fixture', 'HIGH', ?, now(), now())""", vulnerability, cve, kev));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerability_intel_observations (id, vulnerability_id, source_system, source_record_id,
                    severity, in_kev, observed_at, last_seen_at, created_at, updated_at)
                VALUES (gen_random_uuid(), ?, 'NVD', ?, 'HIGH', ?, now(), now(), now(), now())""", vulnerability, cve, kev));
        enter();
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                    risk_score, confidence_score, status, finding_kind, vulnerability_id, asset_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 0, 0.9, 'OPEN', 'VULNERABILITY', ?, ?)""",
                id, tenant.getId(), "R-" + id.toString().substring(0, 8), vulnerability, asset);
        findingSubjects.subjectForFinding(id);
        return id;
    }

    private void aiBomLink(UUID finding, UUID artifact, String deploymentState, String linkStatus) {
        UUID source = UUID.randomUUID();
        UUID resource = UUID.randomUUID();
        boolean linked = "LINKED".equals(deploymentState);
        jdbc.update("INSERT INTO bom_sources (id, tenant_id, bom_type) VALUES (?, ?, 'AIBOM')", source, tenant.getId());
        jdbc.update("""
                INSERT INTO ai_bom_declared_resources (id, tenant_id, source_id, bom_id, resource_kind, name, identity_kind,
                    identity_value, deployment_state, linked_artifact_id, link_method)
                VALUES (?, ?, ?, gen_random_uuid(), 'MODEL', 'model', 'DIGEST', ?, ?, ?, ?)""",
                resource, tenant.getId(), source, "sha256:" + resource, deploymentState, linked ? artifact : null,
                linked ? "DIGEST_MATCH" : null);
        jdbc.update("""
                INSERT INTO ai_bom_resource_vulnerability_links (id, tenant_id, declared_resource_id, finding_id, status)
                VALUES (gen_random_uuid(), ?, ?, ?, ?)""", tenant.getId(), resource, finding, linkStatus);
    }

    /** A seeded AI Grid policy version whose framework mappings are registered. */
    private String[] policyWithFrameworks() {
        return jdbc.query("""
                SELECT p.policy_id, p.version FROM platform.ai_grid_policy_versions p
                 WHERE jsonb_array_length(platform.ai_grid_registered_framework_mappings(p.framework_mappings_json)) > 0
                 ORDER BY p.policy_id, p.version LIMIT 1""",
                rs -> {
                    rs.next();
                    return new String[] {rs.getString(1), rs.getString(2)};
                });
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
