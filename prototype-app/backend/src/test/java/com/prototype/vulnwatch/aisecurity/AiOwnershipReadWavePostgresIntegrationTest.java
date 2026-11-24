package com.prototype.vulnwatch.aisecurity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.aisecurity.service.AiExposureIntelligenceService;
import com.prototype.vulnwatch.aisecurity.service.AiGridApiService;
import com.prototype.vulnwatch.aisecurity.service.AiGridCoverageService;
import com.prototype.vulnwatch.aisecurity.service.AiGridOwnerAssignmentService;
import com.prototype.vulnwatch.aisecurity.service.AiGridR2CertificationService;
import com.prototype.vulnwatch.aisecurity.service.AiGridReconciliationService;
import com.prototype.vulnwatch.aisecurity.service.AiGridRunMetricsService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.AiSubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipResolutionService;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * Real-PostgreSQL proof for Ownership Release 3 F1 with {@code app.ownership.read-waves.ai=*}: the AI Grid readers
 * (artifact lists and detail, the exposure action queue, coverage OWNER, the R2 routing gate, system findings and
 * the run metrics) read the canonical team once AI_GRID is CANONICAL, and fall back to the legacy text otherwise.
 * Wave-off behavior is proved by {@link AiGridOwnerAuthorityPostgresIntegrationTest}, which runs with the wave empty.
 */
@PostgresIntegrationTest
class AiOwnershipReadWavePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ai_owner_read_wave");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.ai", () -> "*");
    }

    @Autowired private AiGridOwnerAssignmentService owners;
    @Autowired private AiSecurityApiService artifactApi;
    @Autowired private AiExposureIntelligenceService intelligence;
    @Autowired private AiGridCoverageService coverage;
    @Autowired private AiGridReconciliationService reconciliation;
    @Autowired private AiGridR2CertificationService certification;
    @Autowired private AiGridRunMetricsService metrics;
    @Autowired private AiGridApiService gridApi;
    @Autowired private AiSubjectAdapter aiSubjects;
    @Autowired private OwnershipResolutionService resolution;
    @Autowired private OwnershipClaimService claims;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;

    @BeforeEach
    void setUp() {
        String slug = "ai-wave-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("admin", "n/a", List.of(new SimpleGrantedAuthority("ROLE_TENANT_ADMIN"))));
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void waveOnCanonicalReturnsTeamId() {
        UUID owned = artifact("owned", "Legacy Co");
        UUID unowned = artifact("unowned", null);
        UUID finding = finding(owned);
        assign(owned);

        var envelope = artifactApi.artifact(tenant, owned).ownership();
        assertThat(envelope.authorityState()).isEqualTo("CANONICAL");
        assertThat(envelope.ownershipStatus()).isEqualTo("OWNED");
        assertThat(envelope.ownerTeamId()).isEqualTo(payments);
        assertThat(envelope.ownerTeam()).isEqualTo("Payments");
        assertThat(envelope.ownerSource()).isEqualTo("MANUAL");
        assertThat(envelope.inheritanceDepth()).isZero();
        assertThat(artifactApi.artifact(tenant, unowned).ownership().ownershipStatus()).isEqualTo("UNOWNED");

        var rows = artifactApi.artifactSummaries(tenant, null, null, null, null, null, null, null, null, null, 0, 50).items();
        assertThat(rows).filteredOn(r -> r.id().equals(owned)).singleElement()
                .satisfies(r -> assertThat(r.ownership().ownerTeamId()).isEqualTo(payments));
        assertThat(artifactApi.knowledgeData(tenant, null, null, null, null, null, null, 0, 50).items()).isEmpty();

        assertThat(intelligence.actionQueue(tenant)).singleElement()
                .satisfies(item -> {
                    assertThat(item.owner()).as("canonical team, not the legacy owner_name").isEqualTo("Payments");
                    assertThat(item.ownership().authorityState()).isEqualTo("CANONICAL");
                    assertThat(item.ownership().ownershipStatus()).isEqualTo("OWNED");
                    assertThat(item.ownership().ownerTeamId()).isEqualTo(payments);
                });
        assertThat(gridApi.systemFindings(tenant, seedSystem(owned))).singleElement()
                .satisfies(f -> assertThat(f.id()).isEqualTo(finding));
    }

    @Test
    void waveOnButDomainLegacyReturnsPendingMigration() {
        UUID legacy = artifact("legacy", "Legacy Co");
        finding(legacy);
        authority("LEGACY");
        enter();

        assertThat(artifactApi.artifact(tenant, legacy).ownership().authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        var row = artifactApi.artifactSummaries(tenant, null, null, null, null, null, null, null, null, null, 0, 50).items().get(0);
        assertThat(row.ownership().authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        assertThat(intelligence.actionQueue(tenant)).singleElement().satisfies(item -> {
            assertThat(item.owner()).isEqualTo("Legacy Co");
            assertThat(item.ownership().authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        });
        assertThatThrownBy(() -> artifactApi.artifactSummaries(tenant, null, null, null, null, null, null, null, null, null, payments, null, 0, 50))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(409));
    }

    @Test
    void rollbackFlipRestoresPreviousShape() {
        UUID artifact = artifact("rollback", "Legacy Co");
        finding(artifact);
        assign(artifact);
        assertThat(intelligence.actionQueue(tenant)).singleElement().satisfies(item -> assertThat(item.owner()).isEqualTo("Payments"));

        authority("LEGACY");
        enter();
        assertThat(artifactApi.artifact(tenant, artifact).ownership().authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        assertThat(intelligence.actionQueue(tenant)).singleElement().satisfies(item -> assertThat(item.owner()).isEqualTo("Legacy Co"));
    }

    @Test
    void aiInventoryOwnerTeamFilter() {
        UUID owned = artifact("owned", null);
        UUID other = artifact("other", null);
        assign(owned);

        assertThat(summaryIds(payments, null)).containsExactly(owned);
        assertThat(summaryIds(null, "UNOWNED")).containsExactly(other);
        assertThat(summaryIds(null, "OWNED")).containsExactly(owned);
        assertThatThrownBy(() -> summaryIds(null, "BOGUS"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
    }

    @Test
    void metricsUseCanonicalStatusWhenWaveOn() {
        UUID owned = artifact("metric-owned", null);
        UUID unowned = artifact("metric-unowned", null);
        UUID run = UUID.randomUUID();
        UUID ownedFinding = finding(owned);
        UUID unownedFinding = finding(unowned);
        assign(owned);

        // Run metrics: the first owner-routed finding is one whose artifact is effectively OWNED, with no owner_group stamp.
        jdbc.update("INSERT INTO ai_grid_run_metrics (run_id) VALUES (?)", run);
        UUID assessment = assessment(run, owned);
        jdbc.update("UPDATE findings SET assessment_id = ? WHERE id = ?", assessment, ownedFinding);
        jdbc.update("UPDATE findings SET assessment_id = ? WHERE id = ?", assessment(run, unowned), unownedFinding);
        metrics.refreshUtilityMetrics(tenant, run, List.of());
        assertThat(jdbc.queryForObject("SELECT first_owner_routed_finding_at FROM ai_grid_run_metrics WHERE run_id = ?",
                java.sql.Timestamp.class, run)).as("canonical owner counted although owner_group is null").isNotNull();

        // R2 OWNER_AND_SLA_ROUTING gate: accepted HIGH exposure with a due date over an OWNED affected artifact.
        UUID exposureFinding = finding(owned);
        jdbc.update("UPDATE findings SET due_at = now() + interval '7 days' WHERE id = ?", exposureFinding);
        UUID exposure = exposure(owned, exposureFinding);
        UUID system = seedSystem(owned);
        jdbc.update("INSERT INTO ai_grid_exposure_associations (id, exposure_path_id, system_id, artifact_id, association_role)"
                + " VALUES (?, ?, ?, ?, 'AFFECTED_SYSTEM')", UUID.randomUUID(), exposure, system, owned);
        jdbc.update("INSERT INTO ai_grid_exposure_dispositions (id, exposure_path_id, disposition, reason, actor)"
                + " VALUES (?, ?, 'ACCEPTED', 'accepted', 'analyst')", UUID.randomUUID(), exposure);
        assertThat(gate()).contains("1/1");

        authority("LEGACY");
        enter();
        assertThat(gate()).as("legacy: no owner_group stamp or confirmed owner_state").contains("0/1");
    }

    @Test
    void coverageOwnerDimensionReadsCanonicalTeam() {
        UUID owned = artifact("coverage-owned", "Legacy Co");
        UUID unowned = artifact("coverage-unowned", null);
        assign(owned);
        UUID run = UUID.randomUUID();
        seedCoverageScope(run, owned);
        seedCoverageScope(run, unowned);
        UUID epoch = coverage.refreshCurrent(tenant, run);
        reconciliation.reconcileCurrent(tenant, epoch, run);
        enter();

        assertThat(coverage.dimensions(tenant)).filteredOn(d -> "OWNER".equals(d.dimension()))
                .extracting(AiGridCoverageService.CoverageDimension::value).containsExactlyInAnyOrder("Payments", "UNOWNED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ai_grid_coverage_gaps WHERE status = 'OPEN' AND state = 'UNRESOLVED_OWNER' AND artifact_id = ?",
                Integer.class, unowned)).isEqualTo(1);
    }

    @Test
    void reconciliationReadsEffectiveStatusAndRaisesUnresolvedOwnerForConflict() {
        // The materialized owner_name copy is stale in both directions: 'Legacy Co' is not the owner, 'UNOWNED' is not unowned.
        UUID staleLabelUnowned = artifact("stale-unowned", "Legacy Co");
        UUID staleLabelOwned = artifact("stale-owned", null);
        UUID conflicted = artifact("conflicted", "Legacy Co");
        aiSubjects.registerArtifacts(100);
        authority("CANONICAL");
        enter();
        owners.putOwner(tenant, staleLabelOwned, null, payments, "assigned", "key-" + staleLabelOwned, "admin");
        resolution.resolveSubject(subjectOf(staleLabelOwned), "test");
        enter();
        UUID platform = teams.createTeam("Platform", null, null, "admin").id();
        for (UUID team : List.of(payments, platform)) {
            claims.recordClaim(new OwnershipClaimService.ClaimRequest(subjectOf(conflicted), team, null, "SERVICENOW", "SERVICENOW", null,
                    "cmdb:" + conflicted + ":" + team, "v1", "sn", java.time.Instant.now(), null, null, null, "sn"));
        }
        resolution.resolveSubject(subjectOf(conflicted), "test");
        enter();
        assertThat(jdbc.queryForObject("SELECT ownership_status FROM ownership_effective_assignment WHERE subject_id = ?", String.class,
                subjectOf(conflicted))).isEqualTo("CONFLICT");

        UUID run = UUID.randomUUID();
        for (UUID a : List.of(staleLabelUnowned, staleLabelOwned, conflicted)) seedCoverageScope(run, a);
        UUID epoch = coverage.refreshCurrent(tenant, run);
        reconciliation.reconcileCurrent(tenant, epoch, run);
        enter();

        assertThat(openOwnerGaps(staleLabelUnowned)).as("effective UNOWNED raises the gap despite a stale label").isEqualTo(1);
        assertThat(openOwnerGaps(conflicted)).as("CONFLICT raises UNRESOLVED_OWNER too").isEqualTo(1);
        assertThat(openOwnerGaps(staleLabelOwned)).as("an effectively OWNED artifact raises none").isZero();
    }

    private int openOwnerGaps(UUID artifact) {
        return jdbc.queryForObject("SELECT count(*) FROM ai_grid_coverage_gaps WHERE status = 'OPEN' AND state = 'UNRESOLVED_OWNER' AND artifact_id = ?",
                Integer.class, artifact);
    }

    // ---------------------------------------------------------------------------------------------------------

    private String gate() {
        return certification.readiness().gates().stream().filter(g -> "OWNER_AND_SLA_ROUTING".equals(g.code())).findFirst().orElseThrow().rationale();
    }

    private List<UUID> summaryIds(UUID team, String status) {
        return artifactApi.artifactSummaries(tenant, null, null, null, null, null, null, null, null, null, team, status, 0, 50).items()
                .stream().map(AiSecurityApiService.ArtifactSummaryResponse::id).toList();
    }

    private void assign(UUID artifact) {
        aiSubjects.registerArtifacts(100);
        authority("CANONICAL");
        enter();
        owners.putOwner(tenant, artifact, null, payments, "assigned", "key-" + artifact, "admin");
        resolution.resolveSubject(subjectOf(artifact), "test");
        enter();
    }

    private UUID artifact(String name, String legacyOwner) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at, attributes_json, owner_name, owner_state)
                VALUES (?, 'AWS', ?, 'AI_AGENT', 'AWS_BEDROCK_AGENT', ?, '111111111111', 'us-east-1', now(), now(), '{}'::jsonb, ?, ?)""",
                id, "arn:" + id, name + "-" + id.toString().substring(0, 6), legacyOwner, legacyOwner == null ? "UNOWNED" : "CONFIRMED");
        return id;
    }

    private UUID finding(UUID artifact) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, created_at, creation_source, display_id, matched_by, risk_score, status, updated_at, finding_kind,
                    last_observed_at)
                VALUES (?, now(), 'MANUAL', ?, 'test', 8.0, 'OPEN', now(), 'AI_POSTURE', now())""", id, "F-" + id.toString().substring(0, 8));
        jdbc.update("INSERT INTO finding_subjects (id, finding_id, subject_type, subject_id, subject_role) VALUES (?, ?, 'ARTIFACT', ?, 'PRIMARY')",
                UUID.randomUUID(), id, artifact);
        return id;
    }

    private UUID assessment(UUID run, UUID artifact) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_grid_assessments (id, run_id, policy_id, policy_version, subject_type, subject_id, selection, applicability,
                    evidence_readiness, decision, reason_code, fingerprint, evaluation_as_of)
                VALUES (?, ?, 'POLICY', '1.0.0', 'ARTIFACT', ?, 'ENABLED', 'APPLICABLE', 'READY', 'FAIL', 'REASON', ?, now())""",
                id, run, artifact, id.toString().replace("-", "") + id.toString().replace("-", "").substring(0, 32));
        return id;
    }

    private UUID exposure(UUID artifact, UUID finding) {
        UUID id = UUID.randomUUID();
        String fp = (id.toString() + id).replace("-", "").substring(0, 64);
        jdbc.update("""
                INSERT INTO ai_grid_exposure_paths (id, fingerprint, correlation_id, correlation_version, root_cause_artifact_id,
                    canonical_path_signature, state, status, severity, title, impact, root_cause, breakpoint, confidence_method,
                    confidence_method_version, confidence, first_observed_at, last_observed_at, last_complete_run_id, finding_id)
                VALUES (?, ?, 'R2_TEST', '1.0.0', ?, ?, 'VALIDATED_EXPOSURE', 'OPEN', 'HIGH', 'Exposure', 'impact', 'cause', 'breakpoint',
                        'TEST', '1.0.0', 0.9, now(), now(), ?, ?)""", id, fp, artifact, fp, UUID.randomUUID(), finding);
        return id;
    }

    private UUID seedSystem(UUID artifact) {
        UUID system = UUID.randomUUID();
        UUID revision = UUID.randomUUID();
        jdbc.update("INSERT INTO ai_grid_systems (id, stable_key, name, current_revision, root_artifact_id) VALUES (?, ?, 'System', 1, ?)",
                system, "sys-" + system, artifact);
        jdbc.update("INSERT INTO ai_grid_system_revisions (id, system_id, revision, membership_hash, source, rationale) VALUES (?, ?, 1, ?, 'TEST', 'test')",
                revision, system, "h".repeat(64));
        jdbc.update("""
                INSERT INTO ai_grid_system_memberships (id, system_revision_id, artifact_id, membership_state, confidence_method,
                    confidence_method_version, confidence) VALUES (?, ?, ?, 'MEMBER', 'TEST', '1', 1.0)""", UUID.randomUUID(), revision, artifact);
        return system;
    }

    private void seedCoverageScope(UUID run, UUID artifact) {
        UUID body = UUID.randomUUID();
        String scope = "AWS:111111111111:us-east-1:BEDROCK_AGENTS:" + artifact;
        jdbc.update("""
                INSERT INTO ai_security_snapshot_scopes (id, run_id, provider, account_id, region, resource_family, scope_key, status,
                    expected_chunks, accepted_chunks, started_at, completed_at)
                VALUES (gen_random_uuid(), ?, 'AWS', '111111111111', 'us-east-1', 'BEDROCK_AGENTS', ?, 'COMPLETE', 1, 1, now(), now())""", run, scope);
        jdbc.update("""
                INSERT INTO ai_grid_snapshot_bodies (id, content_hash, content_json, byte_size, redaction_profile, first_run_id)
                VALUES (?, ?, jsonb_build_object('artifactType','AI_AGENT','nativeKind','AWS_BEDROCK_AGENT'), 1, 'STANDARD_V1', ?)""",
                body, body.toString().replace("-", "") + body.toString().replace("-", ""), run);
        jdbc.update("""
                INSERT INTO ai_grid_snapshot_manifests (id, run_id, artifact_id, scope_key, body_id, schema_version, observed_at)
                VALUES (gen_random_uuid(), ?, ?, ?, ?, '1.0.0', now())""", run, artifact, scope, body);
    }

    private UUID subjectOf(UUID artifact) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM ai_security_artifacts WHERE id = ?", UUID.class, artifact);
    }

    private void authority(String state) {
        boolean canonical = "CANONICAL".equals(state);
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'AI_GRID', ?, ?, CASE WHEN ? THEN now() END, 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state, accepted_by = EXCLUDED.accepted_by,
                       accepted_at = EXCLUDED.accepted_at""", tenant.getId(), state, canonical ? "test" : null, canonical));
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
