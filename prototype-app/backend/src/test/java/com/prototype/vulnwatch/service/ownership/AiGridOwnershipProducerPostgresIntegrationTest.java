package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.AiGridOwnershipProducer.PublishResult;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Real-PostgreSQL proof for the AI Grid ownership producer (Ownership Release 3, E3). */
@PostgresIntegrationTest
class AiGridOwnershipProducerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_ai_producer");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private AiGridOwnershipProducer producer;
    @Autowired private AiGridOwnershipSourceService sources;
    @Autowired private OwnershipReviewService reviewService;
    @Autowired private AiSubjectAdapter aiSubjects;
    @Autowired private TeamNamespaceService teams;
    @Autowired private OwnershipResolutionService resolution;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID identity;

    @BeforeEach
    void setUp() {
        String slug = "own-aip-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        authority("AI_GRID", "DARK");
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        identity = teams.createTeam("Identity", null, null, "admin").id();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_kill_switches WHERE tenant_id = ?", tenant.getId()));
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void tagMapsToTeamClaim() {
        UUID run = UUID.randomUUID();
        UUID a = artifact("{\"tags\":{\"Owned-By\":\"payments\"}}", run, Instant.now());
        PublishResult result = producer.publish(run);
        assertThat(result).isEqualTo(new PublishResult(1, 0, 0));
        var claim = jdbc.queryForMap("SELECT source_kind, priority_class, team_id, source_id, subject_id FROM ownership_claim");
        assertThat(claim).containsEntry("source_kind", "AI_GRID").containsEntry("priority_class", "AI_GRID")
                .containsEntry("team_id", payments).containsEntry("subject_id", subjectOf(a));
        assertThat(claim.get("source_id")).isNull();
        assertThat(producer.publish(run)).as("replay of the same run writes nothing").isEqualTo(new PublishResult(0, 0, 0));
        assertThat(count("ownership_claim")).isEqualTo(1);
    }

    @Test
    void unmappedTagRaisesReviewItem() {
        UUID run = UUID.randomUUID();
        artifact("{\"tags\":{\"team\":\"Nobody Team\",\"owneremail\":\"payments@example.com\"}}", run, Instant.now());
        artifact("{\"tags\":{\"owneremail\":\"Payments\"}}", run, Instant.now());
        PublishResult result = producer.publish(run);
        assertThat(result).isEqualTo(new PublishResult(0, 1, 0));
        assertThat(count("ownership_claim")).isZero();
        var item = jdbc.queryForMap("SELECT item_type, source_kind, unresolved_value_enc, details::text AS details FROM ownership_review_item");
        assertThat(item).containsEntry("item_type", "UNMAPPED_VALUE").containsEntry("source_kind", "AI_GRID");
        assertThat((String) item.get("unresolved_value_enc")).isNotBlank().doesNotContain("Nobody");
        assertThat((String) item.get("details")).doesNotContain("Nobody").doesNotContain("example.com");
    }

    @Test
    void ownershipRulesNotRepublished() {
        UUID run = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ownership_rules (id, condition_json, created_at, execution_order, name, updated_at, user_group)
                VALUES (gen_random_uuid(), '{"conditions":[{"table":"ASSET","column":"cloudProvider","operator":"is","value":"AWS"}]}',
                        now(), 1, 'aws rule', now(), 'Payments')""");
        UUID inferred = artifact("{\"tags\":{}}", run, Instant.now());
        UUID confirmed = artifact("{\"tags\":{}}", run, Instant.now());
        jdbc.update("UPDATE ai_security_artifacts SET owner_name = 'Payments', owner_state = 'INFERRED' WHERE id = ?", inferred);
        jdbc.update("UPDATE ai_security_artifacts SET owner_name = 'Identity', owner_state = 'CONFIRMED' WHERE id = ?", confirmed);
        assertThat(producer.publish(run)).isEqualTo(new PublishResult(0, 0, 0));
        assertThat(count("ownership_claim")).isZero();
    }

    @Test
    void legacyDomainPublishesNothing() {
        authority("AI_GRID", "LEGACY");
        enter();
        UUID run = UUID.randomUUID();
        artifact("{\"tags\":{\"owner\":\"Payments\"}}", run, Instant.now());
        assertThat(producer.publish(run)).isEqualTo(new PublishResult(0, 0, 0));
        assertThat(count("ownership_claim")).isZero();
        assertThat(count("ownership_review_item")).isZero();
    }

    @Test
    void claimsPausedUntilCanonical() {
        UUID run = UUID.randomUUID();
        UUID a = artifact("{\"tags\":{\"owner\":\"Payments\"}}", run, Instant.now());
        assertThat(producer.publish(run).claims()).isEqualTo(1);
        resolution.resolveSubject(subjectOf(a), "test");
        assertThat(jdbc.queryForObject("SELECT team_id FROM ownership_assignment WHERE subject_id = ?", UUID.class, subjectOf(a)))
                .as("evidence only while AI_GRID is DARK").isNull();

        authority("AI_GRID", "CANONICAL");
        enter();
        resolution.resolveSubject(subjectOf(a), "test");
        assertThat(jdbc.queryForObject("SELECT team_id FROM ownership_assignment WHERE subject_id = ?", UUID.class, subjectOf(a)))
                .isEqualTo(payments);
    }

    @Test
    void anomalousRunHolds() {
        UUID run1 = UUID.randomUUID();
        for (int i = 0; i < 100; i++) artifact("{\"tags\":{\"owner\":\"Payments\"}}", run1, Instant.now());
        assertThat(producer.publish(run1).claims()).isEqualTo(100);

        UUID run2 = UUID.randomUUID();
        jdbc.update("UPDATE ai_security_artifact_sources SET run_id = ?", run2);
        jdbc.update("UPDATE ai_security_artifacts SET attributes_json = '{\"tags\":{\"owner\":\"Identity\"}}'");
        assertThat(producer.publish(run2)).isEqualTo(new PublishResult(0, 0, 0));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE' AND team_id = ?", Integer.class, payments))
                .isEqualTo(100);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_review_item WHERE item_type = 'PRODUCER_ANOMALY'", Integer.class)).isEqualTo(1);
    }

    @Test
    void heldRunWithoutApprovalStaysHeld() {
        UUID held = holdAnAnomalousRun();
        UUID retry = UUID.randomUUID();
        jdbc.update("UPDATE ai_security_artifact_sources SET run_id = ?", retry);
        assertThat(producer.publish(retry)).as("the source is paused, so the retry writes nothing").isEqualTo(new PublishResult(0, 0, 0));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE' AND team_id = ?", Integer.class, payments))
                .isEqualTo(100);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_review_item WHERE item_type = 'PRODUCER_ANOMALY' AND state = 'OPEN'",
                Integer.class)).isEqualTo(1);
        assertThat(held).isNotNull();
    }

    @Test
    void approvedHeldRunAppliesExactlyOnce() {
        holdAnAnomalousRun();
        UUID item = jdbc.queryForObject("SELECT id FROM ownership_review_item WHERE item_type = 'PRODUCER_ANOMALY' AND state = 'OPEN'", UUID.class);
        sources.closeReviewItem(item, "RESOLVED", "reviewed", "admin");
        assertThat(jdbc.queryForObject("SELECT details_json::text FROM audit_events WHERE action = 'ownership.ai_grid_producer.anomaly_reviewed'",
                String.class)).contains("\"anomalyApproved\": true");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_review_item WHERE state = 'OPEN' AND item_type = 'PRODUCER_ANOMALY'",
                Integer.class)).isZero();

        UUID approvedRun = UUID.randomUUID();
        jdbc.update("UPDATE ai_security_artifact_sources SET run_id = ?", approvedRun);
        assertThat(producer.publish(approvedRun).claims()).as("the approved run applies the reviewed changes").isEqualTo(100);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE' AND team_id = ?", Integer.class, identity))
                .isEqualTo(100);

        // The approval was consumed: the next anomalous run is held again.
        UUID next = UUID.randomUUID();
        jdbc.update("UPDATE ai_security_artifact_sources SET run_id = ?", next);
        jdbc.update("UPDATE ai_security_artifacts SET attributes_json = '{\"tags\":{\"owner\":\"Payments\"}}'");
        assertThat(producer.publish(next)).isEqualTo(new PublishResult(0, 0, 0));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE' AND team_id = ?", Integer.class, identity))
                .isEqualTo(100);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_review_item WHERE state = 'OPEN' AND item_type = 'PRODUCER_ANOMALY'",
                Integer.class)).isEqualTo(1);
    }

    @Test
    void anApprovalIsBoundToTheHeldRunAndNotToWhateverComesNext() {
        // STRIDE finding 3: the admin approved "100 artifacts move Payments to Identity", not the next run's other changes.
        holdAnAnomalousRun();
        UUID item = jdbc.queryForObject("SELECT id FROM ownership_review_item WHERE item_type = 'PRODUCER_ANOMALY' AND state = 'OPEN'", UUID.class);
        sources.closeReviewItem(item, "RESOLVED", "reviewed", "admin");

        UUID different = UUID.randomUUID();
        jdbc.update("UPDATE ai_security_artifact_sources SET run_id = ?", different);
        for (int i = 0; i < 100; i++) artifact("{\"tags\":{\"owner\":\"Payments\"}}", different, Instant.now());
        assertThat(producer.publish(different)).as("a run proposing other changes is judged by the gate, not waved through")
                .isEqualTo(new PublishResult(0, 0, 0));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE' AND team_id = ?", Integer.class, payments))
                .isEqualTo(100);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE' AND team_id = ?", Integer.class, identity))
                .isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_review_item WHERE state = 'OPEN' AND item_type = 'PRODUCER_ANOMALY'",
                Integer.class)).isEqualTo(1);
    }

    @Test
    void dismissedAnomalyResumesWithoutApproval() {
        holdAnAnomalousRun();
        UUID item = jdbc.queryForObject("SELECT id FROM ownership_review_item WHERE item_type = 'PRODUCER_ANOMALY' AND state = 'OPEN'", UUID.class);
        sources.closeReviewItem(item, "DISMISSED", null, "admin");
        UUID retry = UUID.randomUUID();
        jdbc.update("UPDATE ai_security_artifact_sources SET run_id = ?", retry);
        assertThat(producer.publish(retry)).as("resumed but not approved: judged again and held").isEqualTo(new PublishResult(0, 0, 0));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE' AND team_id = ?", Integer.class, payments))
                .isEqualTo(100);
    }

    @Test
    void resolvingAnItemWhileNotPausedGrantsNoApproval() {
        UUID item = reviewService.raise("PRODUCER_ANOMALY", "PRODUCER_ANOMALY|AI_GRID|AI_GRID", null, "AI_GRID", java.util.Map.of());
        sources.closeReviewItem(item, "RESOLVED", null, "admin");
        assertThat(jdbc.queryForObject("SELECT details_json::text FROM audit_events WHERE action = 'ownership.ai_grid_producer.anomaly_reviewed'",
                String.class)).contains("\"anomalyApproved\": false");
    }

    private UUID holdAnAnomalousRun() {
        UUID run1 = UUID.randomUUID();
        for (int i = 0; i < 100; i++) artifact("{\"tags\":{\"owner\":\"Payments\"}}", run1, Instant.now());
        assertThat(producer.publish(run1).claims()).isEqualTo(100);
        UUID run2 = UUID.randomUUID();
        jdbc.update("UPDATE ai_security_artifact_sources SET run_id = ?", run2);
        jdbc.update("UPDATE ai_security_artifacts SET attributes_json = '{\"tags\":{\"owner\":\"Identity\"}}'");
        assertThat(producer.publish(run2)).isEqualTo(new PublishResult(0, 0, 0));
        return run2;
    }

    @Test
    void partialObservationEndsNothing() {
        UUID run1 = UUID.randomUUID();
        UUID partial = artifact("{\"tags\":{\"owner\":\"Payments\"}}", run1, Instant.now());
        UUID absent = artifact("{\"tags\":{\"owner\":\"Payments\"}}", run1, Instant.now());
        UUID full = artifact("{\"tags\":{\"owner\":\"Payments\"}}", run1, Instant.now());
        assertThat(producer.publish(run1).claims()).isEqualTo(3);

        UUID run2 = UUID.randomUUID();
        jdbc.update("UPDATE ai_security_artifact_sources SET run_id = ? WHERE artifact_id <> ?", run2, absent);
        jdbc.update("UPDATE ai_security_artifacts SET attributes_json = '{}' WHERE id = ?", partial);
        jdbc.update("UPDATE ai_security_artifacts SET attributes_json = '{\"tags\":{\"Name\":\"x\"}}' WHERE id = ?", full);
        assertThat(producer.publish(run2).ended()).as("only the fully observed artifact ends").isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE'", Integer.class)).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE status = 'ACTIVE' AND subject_id = ?", Integer.class, subjectOf(full)))
                .isZero();
    }

    @Test
    void claimCarriesStaleAndExpiryFromSchedule() {
        Instant observed = Instant.now().truncatedTo(ChronoUnit.SECONDS).minus(Duration.ofHours(1));
        UUID defaultRun = UUID.randomUUID();
        UUID byDefault = artifact("{\"tags\":{\"owner\":\"Payments\"}}", defaultRun, observed);
        producer.publish(defaultRun);
        assertThat(window(byDefault)).containsExactly(Duration.ofHours(48), Duration.ofHours(72));

        UUID aws = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO aws_discovery_configs (id, auth_type, auto_sync_enabled, created_at, enabled, interval_minutes, regions_json,
                    resource_types_json, source_system, updated_at)
                VALUES (?, 'INSTANCE_METADATA', false, now(), true, 4320, '[]', '[]', 'aws', now())""", aws);
        UUID connector = UUID.randomUUID();
        jdbc.update("INSERT INTO ai_security_connector_configs (id, provider, account_id, source_config_id) VALUES (?, 'AWS', '111111111111', ?)",
                connector, aws);
        UUID configuredRun = UUID.randomUUID();
        UUID configured = artifact("{\"tags\":{\"owner\":\"Identity\"}}", configuredRun, observed);
        jdbc.update("UPDATE ai_security_artifact_sources SET connector_config_id = ? WHERE artifact_id = ?", connector, configured);
        producer.publish(configuredRun);
        assertThat(window(configured)).containsExactly(Duration.ofDays(6), Duration.ofDays(9));
    }

    private Duration[] window(UUID artifact) {
        var row = jdbc.queryForMap("SELECT observed_at, stale_after, expires_at FROM ownership_claim WHERE subject_id = ?", subjectOf(artifact));
        Instant observed = ((Timestamp) row.get("observed_at")).toInstant();
        return new Duration[] {Duration.between(observed, ((Timestamp) row.get("stale_after")).toInstant()),
                Duration.between(observed, ((Timestamp) row.get("expires_at")).toInstant())};
    }

    private UUID artifact(String attributes, UUID run, Instant observedAt) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at, attributes_json)
                VALUES (?, 'AWS', ?, 'AGENT', 'bedrock-agent', ?, '111111111111', 'us-east-1', now(), now(), ?::jsonb)""",
                id, "arn:" + id, "agent-" + id.toString().substring(0, 6), attributes);
        jdbc.update("""
                INSERT INTO ai_security_artifact_sources (id, artifact_id, scope_key, run_id, observed_at, evidence_hash)
                VALUES (?, ?, 'scope', ?, ?, 'hash')""", UUID.randomUUID(), id, run, Timestamp.from(observedAt));
        aiSubjects.registerArtifacts(1000);
        return id;
    }

    private UUID subjectOf(UUID artifact) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM ai_security_artifacts WHERE id = ?", UUID.class, artifact);
    }

    private int count(String table) {
        return jdbc.queryForObject("SELECT count(*) FROM " + table, Integer.class);
    }

    private void authority(String domain, String state) {
        boolean canonical = "CANONICAL".equals(state);
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, ?, CASE WHEN ? THEN now() END, 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state, accepted_by = EXCLUDED.accepted_by,
                       accepted_at = EXCLUDED.accepted_at""", tenant.getId(), domain, state, canonical ? "test" : null, canonical));
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
