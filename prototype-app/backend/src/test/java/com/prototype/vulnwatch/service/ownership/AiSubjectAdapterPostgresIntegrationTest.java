package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Real-PostgreSQL proof for AI artifact and system subjects and their parent edges (Ownership Release 3, E1). */
@PostgresIntegrationTest
class AiSubjectAdapterPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_ai_subjects");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private AiSubjectAdapter ai;
    @Autowired private OwnershipSubjectService subjects;
    @Autowired private OwnershipMaintenanceJob maintenance;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;

    @BeforeEach
    void setUp() {
        String slug = "own-ai-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void registersArtifactAndSystemSubjects() {
        dark();
        UUID a = artifact("agent-a");
        UUID b = artifact("model-b");
        UUID system = system("sys-checkout");
        member(system, 1, a, b);

        assertThat(ai.registerArtifacts(100)).isEqualTo(2);
        assertThat(ai.registerSystems(100)).isEqualTo(1);
        assertThat(ai.syncEdges(100)).isEqualTo(2);

        UUID subjectA = artifactSubject(a);
        assertThat(subjectA).isNotNull();
        assertThat(jdbc.queryForMap("SELECT subject_type, source_object_id, context_key FROM ownership_subject WHERE id = ?", subjectA))
                .containsEntry("subject_type", "AI_ARTIFACT").containsEntry("source_object_id", a.toString()).containsEntry("context_key", "");
        assertThat(jdbc.queryForMap("SELECT subject_type, source_object_id, context_key FROM ownership_subject WHERE id = ?", systemSubject(system)))
                .containsEntry("subject_type", "AI_SYSTEM").containsEntry("source_object_id", "sys-checkout").containsEntry("context_key", "");
        assertThat(subjects.currentParent(subjectA)).contains(systemSubject(system));
        assertThat(subjects.currentParent(artifactSubject(b))).contains(systemSubject(system));
    }

    @Test
    void legacyDomainRegistersNothing() {
        UUID a = artifact("agent-a");
        UUID system = system("sys-legacy");
        member(system, 1, a);

        maintenance.runForTenant(tenant);
        enter();

        assertThat(artifactSubject(a)).isNull();
        assertThat(systemSubject(system)).isNull();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_subject WHERE subject_type IN ('AI_ARTIFACT','AI_SYSTEM')", Integer.class)).isZero();

        dark();
        maintenance.runForTenant(tenant);
        enter();
        assertThat(artifactSubject(a)).isNotNull();
        assertThat(systemSubject(system)).isNotNull();
        assertThat(subjects.currentParent(artifactSubject(a))).contains(systemSubject(system));
    }

    @Test
    void membershipEdgeFollowsCurrentRevision() {
        dark();
        UUID a = artifact("agent-a");
        UUID b = artifact("model-b");
        UUID system = system("sys-revisions");
        member(system, 1, a, b);
        registerAll();
        assertThat(subjects.currentParent(artifactSubject(b))).contains(systemSubject(system));

        member(system, 2, a);
        jdbc.update("UPDATE ai_grid_systems SET current_revision = 2 WHERE id = ?", system);
        assertThat(ai.syncEdges(100)).as("the dropped member's edge retires").isEqualTo(1);

        assertThat(subjects.currentParent(artifactSubject(a))).contains(systemSubject(system));
        assertThat(subjects.currentParent(artifactSubject(b))).isEmpty();
        assertThat(jdbc.queryForObject("SELECT status FROM ownership_subject_edge WHERE child_subject_id = ?", String.class, artifactSubject(b)))
                .isEqualTo("RETIRED");
    }

    @Test
    void cyclicContainsEdgeIsSkippedAndReported() {
        dark();
        UUID a = artifact("a");
        UUID b = artifact("b");
        UUID c = artifact("c");
        relate(a, b, "CONTAINS");
        relate(b, a, "CONTAINS");

        registerAll();

        assertThat(artifactSubject(a)).isNotNull();
        assertThat(artifactSubject(b)).isNotNull();
        assertThat(artifactSubject(c)).as("every subject still registers").isNotNull();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_subject_edge WHERE status = 'ACTIVE'", Integer.class))
                .as("only the edge that does not close the cycle is kept").isEqualTo(1);
        assertThat(openRejections()).hasSize(1);
        assertThat(jdbc.queryForObject("SELECT details->>'detail' FROM ownership_review_item WHERE item_type = 'CONFLICT'", String.class))
                .isEqualTo("AI_EDGE_REJECTED");

        ai.syncEdges(100);
        assertThat(openRejections()).as("raised once, not per pass").hasSize(1);
        assertThat(jdbc.queryForObject("SELECT occurrence_count FROM ownership_review_item WHERE item_type = 'CONFLICT'", Integer.class)).isEqualTo(1);
    }

    @Test
    void depthOverSixIsSkippedAndReported() {
        dark();
        List<UUID> chain = new ArrayList<>();
        for (int i = 0; i < 8; i++) chain.add(artifact("chain-" + i));
        for (int i = 0; i < 7; i++) relate(chain.get(i), chain.get(i + 1), "CONTAINS_RESOURCE");

        registerAll();

        for (UUID id : chain) assertThat(artifactSubject(id)).isNotNull();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_subject_edge WHERE status = 'ACTIVE'", Integer.class)).isEqualTo(6);
        assertThat(openRejections()).hasSize(1);
        assertThat(jdbc.queryForObject("SELECT details->>'reason' FROM ownership_review_item WHERE item_type = 'CONFLICT'", String.class))
                .isEqualTo("DEPTH");
    }

    @Test
    void versionOfPointsFromTheVersionToItsAgentAndContainmentBeatsMembership() {
        dark();
        UUID agent = artifact("agent");
        UUID version = artifact("agent-v1");
        UUID system = system("sys-versions");
        relate(version, agent, "VERSION_OF");
        member(system, 1, agent, version);

        registerAll();

        assertThat(subjects.currentParent(artifactSubject(version))).contains(artifactSubject(agent));
        assertThat(subjects.currentParent(artifactSubject(agent))).contains(systemSubject(system));
    }

    @Test
    void idempotentOnRerun() {
        dark();
        UUID a = artifact("a");
        UUID b = artifact("b");
        UUID system = system("sys-idem");
        member(system, 1, a);
        relate(a, b, "CONTAINS");
        registerAll();

        assertThat(ai.registerArtifacts(100)).isZero();
        assertThat(ai.registerSystems(100)).isZero();
        assertThat(ai.syncEdges(100)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_subject WHERE subject_type IN ('AI_ARTIFACT','AI_SYSTEM')", Integer.class))
                .isEqualTo(3);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_subject_edge", Integer.class)).isEqualTo(2);
    }

    // ----- helpers ------------------------------------------------------------------------------------------

    private void registerAll() {
        ai.registerArtifacts(1000);
        ai.registerSystems(1000);
        ai.syncEdges(1000);
    }

    private List<UUID> openRejections() {
        return jdbc.queryForList("SELECT id FROM ownership_review_item WHERE item_type = 'CONFLICT' AND state = 'OPEN'", UUID.class);
    }

    private UUID artifact(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at)
                VALUES (?, 'AWS', ?, 'AGENT', 'bedrock-agent', ?, '111111111111', 'us-east-1', now(), now())""", id, "arn:" + id, name);
        return id;
    }

    private UUID system(String stableKey) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO ai_grid_systems (id, stable_key, name, current_revision) VALUES (?, ?, ?, 1)", id, stableKey, stableKey);
        return id;
    }

    private void member(UUID system, int revision, UUID... artifacts) {
        UUID revisionId = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_grid_system_revisions (id, system_id, revision, membership_hash, source, rationale)
                VALUES (?, ?, ?, 'h', 'TEST', 'test')""", revisionId, system, revision);
        for (UUID artifact : artifacts) {
            jdbc.update("""
                    INSERT INTO ai_grid_system_memberships (id, system_revision_id, artifact_id, membership_state, confidence_method,
                        confidence_method_version, confidence)
                    VALUES (?, ?, ?, 'ACCEPTED', 'TEST', '1', 1)""", UUID.randomUUID(), revisionId, artifact);
        }
    }

    private void relate(UUID source, UUID target, String type) {
        jdbc.update("""
                INSERT INTO ai_security_relationships (id, source_artifact_id, target_artifact_id, relationship_type, scope_key, run_id,
                    first_observed_at, last_observed_at)
                VALUES (?, ?, ?, ?, 'scope', ?, now(), now())""", UUID.randomUUID(), source, target, type, UUID.randomUUID());
    }

    private UUID artifactSubject(UUID artifact) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM ai_security_artifacts WHERE id = ?", UUID.class, artifact);
    }

    private UUID systemSubject(UUID system) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM ai_grid_systems WHERE id = ?", UUID.class, system);
    }

    private void dark() {
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, updated_by) VALUES (?, 'AI_GRID', 'DARK', 'test')""",
                tenant.getId()));
        enter();
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
