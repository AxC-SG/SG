package com.prototype.vulnwatch.aisecurity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.aisecurity.service.AiGridFindingService;
import com.prototype.vulnwatch.aisecurity.service.AiGridOwnerAssignmentService;
import com.prototype.vulnwatch.aisecurity.service.AiGridOwnershipService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.AiSubjectAdapter;
import com.prototype.vulnwatch.service.ownership.ManualAssignmentService.Preview;
import com.prototype.vulnwatch.service.ownership.OwnershipResolutionService;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.List;
import java.util.Map;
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
 * Real-PostgreSQL proof for Ownership Release 3 E5: once AI_GRID is CANONICAL the legacy AI Grid owner writers stop and
 * {@code PUT /ai-artifacts/{id}/owner} becomes a manual assignment; while LEGACY nothing changes.
 */
@PostgresIntegrationTest
class AiGridOwnerAuthorityPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ai_owner_authority");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private AiGridOwnerAssignmentService owners;
    @Autowired private AiGridOwnershipService ownership;
    @Autowired private AiGridFindingService findingService;
    @Autowired private AiSecurityApiService artifactApi;
    @Autowired private AiSubjectAdapter aiSubjects;
    @Autowired private OwnershipResolutionService resolution;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;

    @BeforeEach
    void setUp() {
        String slug = "ai-own-" + UUID.randomUUID().toString().substring(0, 8);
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
    void legacyConfirmStillWritesOwnerGroup() {
        UUID artifact = artifact("{\"tags\":{}}");
        UUID finding = finding(artifact);
        owners.putOwner(tenant, artifact, "Payments Legacy", null, "legacy confirm", null, "admin");
        enter();
        var row = jdbc.queryForMap("SELECT owner_name, owner_state FROM ai_security_artifacts WHERE id = ?", artifact);
        assertThat(row).containsEntry("owner_name", "Payments Legacy").containsEntry("owner_state", "CONFIRMED");
        assertThat(jdbc.queryForObject("SELECT owner_group FROM findings WHERE id = ?", String.class, finding)).isEqualTo("Payments Legacy");
        assertThat(count("ai_grid_owner_history")).isEqualTo(1);
        assertThat(count("ownership_claim")).isZero();
        assertThat(artifactApi.artifact(tenant, artifact).ownership().authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        enter();

        // A DARK tenant is legacy too: the canonical writers are not accepted yet.
        authority("DARK");
        enter();
        owners.putOwner(tenant, artifact, "Payments Dark", null, "still legacy", null, "admin");
        enter();
        assertThat(jdbc.queryForObject("SELECT owner_name FROM ai_security_artifacts WHERE id = ?", String.class, artifact)).isEqualTo("Payments Dark");
    }

    @Test
    void canonicalConfirmCreatesManualClaimAndNoOwnerGroup() {
        UUID artifact = artifact("{\"tags\":{}}");
        UUID finding = finding(artifact);
        aiSubjects.registerArtifacts(100);
        authority("CANONICAL");
        enter();

        assertThatThrownBy(() -> owners.putOwner(tenant, artifact, "Payments", payments, "no key", null, "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
        assertThatThrownBy(() -> owners.putOwner(tenant, artifact, "Payments", null, "no team", "key-0", "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
        assertThatThrownBy(() -> owners.putOwner(tenant, UUID.randomUUID(), "Payments", payments, "wrong id", "key-0", "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(404));

        Object result = owners.putOwner(tenant, artifact, null, payments, "Payments owns it", "key-1", "admin");
        assertThat(result).isInstanceOf(Preview.class);
        UUID subject = subjectOf(artifact);
        assertThat(jdbc.queryForMap("SELECT source_kind, team_id, status FROM ownership_claim WHERE subject_id = ?", subject))
                .containsEntry("source_kind", "MANUAL").containsEntry("team_id", payments).containsEntry("status", "ACTIVE");
        resolution.resolveSubject(subject, "test");
        assertThat(jdbc.queryForObject("SELECT owner_team_id FROM ownership_effective_assignment WHERE subject_id = ?", UUID.class, subject))
                .isEqualTo(payments);

        // F1: the AI read wave is empty in this class, so the detail stays legacy even though the domain is canonical.
        assertThat(artifactApi.artifact(tenant, artifact).ownership()).isEqualTo(
                new AiSecurityApiService.OwnershipEnvelope("LEGACY_PENDING_MIGRATION", "AI_GRID", null, null, null));
        enter();
        owners.putOwner(tenant, artifact, null, payments, "Payments owns it", "key-1", "admin");
        assertThat(count("ownership_claim")).as("a replayed key records nothing new").isEqualTo(1);

        var legacy = jdbc.queryForMap("SELECT owner_name, owner_state FROM ai_security_artifacts WHERE id = ?", artifact);
        assertThat(legacy.get("owner_name")).isNull();
        assertThat(legacy.get("owner_state")).isNotEqualTo("CONFIRMED");
        assertThat(jdbc.queryForObject("SELECT owner_group FROM findings WHERE id = ?", String.class, finding)).isNull();
        assertThat(count("ai_grid_owner_history")).isZero();

        // The legacy confirm path writes nothing once canonical.
        ownership.confirm(tenant, artifact, "Somebody Else", "admin", "legacy call");
        assertThat(jdbc.queryForObject("SELECT owner_name FROM ai_security_artifacts WHERE id = ?", String.class, artifact)).isNull();
        assertThat(count("ai_grid_owner_history")).isZero();
    }

    @Test
    void canonicalRunWritesNoLegacyOwnerColumns() {
        UUID run = UUID.randomUUID();
        UUID tagged = artifact("{\"tags\":{\"owner\":\"Payments\"}}");
        UUID untagged = artifact("{\"tags\":{}}");
        for (UUID a : List.of(tagged, untagged)) source(a, run);
        aiSubjects.registerArtifacts(100);
        authority("CANONICAL");
        enter();

        ownership.resolveRun(tenant, run);
        assertThat(jdbc.queryForList("SELECT owner_name FROM ai_security_artifacts WHERE owner_name IS NOT NULL OR owner_state <> 'UNOWNED'"))
                .as("no owner column is written").isEmpty();
        assertThat(count("ai_grid_owner_history")).isZero();
        assertThat(count("ai_grid_coverage_gaps WHERE status = 'OPEN' AND state = 'UNRESOLVED_OWNER'"))
                .as("gaps follow the effective status, not the tags").isEqualTo(2);

        owners.putOwner(tenant, tagged, null, payments, "assigned", "key-1", "admin");
        resolution.resolveSubject(subjectOf(tagged), "test");
        ownership.resolveRun(tenant, run);
        assertThat(count("ai_grid_coverage_gaps WHERE status = 'OPEN' AND state = 'UNRESOLVED_OWNER'")).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT artifact_id FROM ai_grid_coverage_gaps WHERE status = 'OPEN'", UUID.class)).isEqualTo(untagged);
        assertThat(count("ai_grid_owner_history")).isZero();
    }

    @Test
    void canonicalFindingCreationLeavesOwnerGroupNull() {
        UUID artifact = artifact("{\"tags\":{}}");
        jdbc.update("UPDATE ai_security_artifacts SET owner_name = 'Leftover Team', owner_state = 'CONFIRMED' WHERE id = ?", artifact);
        authority("CANONICAL");
        enter();
        findingService.reconcile(tenant, new AiGridFindingService.AssessmentResult(UUID.randomUUID(), UUID.randomUUID(), "POLICY", "1.0.0",
                "Policy", "HIGH", "ENABLED", "FAIL", "REASON", artifact, "fp-" + UUID.randomUUID(), Map.of(), "ARTIFACT"));
        enter();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings WHERE finding_kind = 'AI_POSTURE'", Integer.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT owner_group FROM findings WHERE finding_kind = 'AI_POSTURE'", String.class)).isNull();

        authority("LEGACY");
        enter();
        findingService.reconcile(tenant, new AiGridFindingService.AssessmentResult(UUID.randomUUID(), UUID.randomUUID(), "POLICY", "1.0.0",
                "Policy", "HIGH", "ENABLED", "FAIL", "REASON", artifact, "fp-" + UUID.randomUUID(), Map.of(), "ARTIFACT"));
        enter();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings WHERE finding_kind = 'AI_POSTURE' AND owner_group = 'Leftover Team'",
                Integer.class)).as("LEGACY still stamps the owner group").isEqualTo(1);
    }

    @Test
    void waveOffReturnsLegacyEnvelope() {
        UUID artifact = artifact("{\"tags\":{}}");
        aiSubjects.registerArtifacts(100);
        authority("CANONICAL");
        enter();
        owners.putOwner(tenant, artifact, null, payments, "assigned", "key-wave-off", "admin");
        resolution.resolveSubject(subjectOf(artifact), "test");
        enter();
        assertThat(artifactApi.artifact(tenant, artifact).ownership().authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        var row = artifactApi.artifactSummaries(tenant, null, null, null, null, null, null, null, null, null, 0, 50).items().get(0);
        assertThat(row.ownership().authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        assertThatThrownBy(() -> artifactApi.artifactSummaries(tenant, null, null, null, null, null, null, null, null, null, payments, null, 0, 50))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(409));
    }

    private UUID artifact(String attributes) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at, attributes_json)
                VALUES (?, 'AWS', ?, 'AGENT', 'bedrock-agent', ?, '111111111111', 'us-east-1', now(), now(), ?::jsonb)""",
                id, "arn:" + id, "agent-" + id.toString().substring(0, 6), attributes);
        return id;
    }

    private void source(UUID artifact, UUID run) {
        jdbc.update("INSERT INTO ai_security_artifact_sources (id, artifact_id, scope_key, run_id, observed_at, evidence_hash)"
                + " VALUES (?, ?, 'scope', ?, now(), 'hash')", UUID.randomUUID(), artifact, run);
    }

    private UUID finding(UUID artifact) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, created_at, creation_source, display_id, matched_by, risk_score, status, updated_at, finding_kind)
                VALUES (?, now(), 'MANUAL', ?, 'test', 1.0, 'OPEN', now(), 'AI_POSTURE')""", id, "F-" + id.toString().substring(0, 6));
        jdbc.update("INSERT INTO finding_subjects (id, finding_id, subject_type, subject_id, subject_role) VALUES (?, ?, 'ARTIFACT', ?, 'PRIMARY')",
                UUID.randomUUID(), id, artifact);
        return id;
    }

    private UUID subjectOf(UUID artifact) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM ai_security_artifacts WHERE id = ?", UUID.class, artifact);
    }

    private int count(String tableAndWhere) {
        return jdbc.queryForObject("SELECT count(*) FROM " + tableAndWhere, Integer.class);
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
