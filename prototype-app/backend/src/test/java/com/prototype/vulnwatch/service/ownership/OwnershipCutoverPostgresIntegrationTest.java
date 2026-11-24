package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.Domain;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.State;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipCutoverService.Qualification;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Consumer;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Summary;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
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
import org.springframework.web.server.ResponseStatusException;

/** Real-PostgreSQL proof for the domain-aware read adapter, dark populate/qualify and the CORE authority switch (§15). */
@PostgresIntegrationTest
class OwnershipCutoverPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_cutover");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.inventory", () -> "*");
        registry.add("app.ownership.read-waves.findings", () -> "*");
    }

    @Autowired private OwnershipCutoverService cutover;
    @Autowired private OwnershipReadAdapter reads;
    @Autowired private OwnershipMaintenanceJob maintenance;
    @Autowired private OwnershipClaimService claims;
    @Autowired private AiSubjectAdapter aiSubjects;
    @Autowired private FindingSubjectAdapterRegistry findingAdapters;
    @Autowired private OwnershipResolutionService resolution;
    @Autowired private OwnershipReviewService reviews;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;

    @BeforeEach
    void setUp() {
        String slug = "own-cut-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void legacyRowsArePendingMigrationNeverUnowned() {
        UUID asset = asset("web-1", "Payments Legacy");
        UUID unlabelled = asset("web-2", null);
        List<Summary> rows = reads.forAssets(List.of(asset, unlabelled));
        assertThat(rows).extracting(Summary::authorityState).containsOnly("LEGACY_PENDING_MIGRATION");
        assertThat(rows.get(0).legacyOwnerLabel()).isEqualTo("Payments Legacy");
        assertThat(rows).extracting(Summary::ownershipStatus).containsOnlyNulls();
        assertThat(reads.filter(Consumer.INVENTORY, payments, null, 10, null)).isEmpty();
        assertThat(reads.coverage(Consumer.INVENTORY).authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
    }

    @Test
    void darkPopulateQualifyThenGoMakesReadsCanonicalAndClosesRollback() {
        UUID owned = asset("web-1", "Payments");
        UUID orphan = asset("web-2", "Somebody Else");
        UUID finding = finding(owned, "VULNERABILITY");
        UUID aiFinding = finding(owned, "AI_POSTURE");
        assertThatThrownBy(() -> cutover.transition(Domain.CORE, State.CANONICAL, null, "admin")).isInstanceOf(ResponseStatusException.class);

        cutover.transition(Domain.CORE, State.DARK, null, "admin");
        enter();
        Qualification before = cutover.qualify(Domain.CORE);
        assertThat(before.passed()).isFalse();
        assertThat(before.blockers()).anyMatch(b -> b.startsWith("unlinkedAssets"));
        // Link backlog (evidence for the campaigns and tickets read waves): the open VULNERABILITY finding, not the AI one.
        assertThat(before.checks()).containsEntry("evidence.linkBacklogOpenFindings", 1L).containsEntry("evidence.linkBacklogOccurrences", 0L);

        maintenance.runForTenant(tenant); // populate: links both assets and the finding to subjects
        enter();
        claims.recordClaim(new ClaimRequest(inventory.subjectForAsset(owned).orElseThrow(), payments, null, "SERVICENOW", "SERVICENOW",
                null, "servicenow:cmdb_ci:web-1:support_group", "1", "sn", Instant.now(), null, null, null, "sn"));
        // Still DARK: readers see legacy values.
        assertThat(reads.forAssets(List.of(owned)).get(0).authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");

        Qualification ready = cutover.qualify(Domain.CORE);
        assertThat(ready.passed()).as(String.valueOf(ready.blockers())).isTrue();
        assertThat(ready.checks()).containsEntry("evidence.linkBacklogOpenFindings", 0L);
        assertThat(ready.comparison().match()).isEqualTo(1);
        assertThat(ready.comparison().legacyOnly()).isEqualTo(1);
        assertThatThrownBy(() -> cutover.transition(Domain.CORE, State.CANONICAL, "not-the-hash", "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(409));

        cutover.transition(Domain.CORE, State.CANONICAL, ready.reportHash(), "approver");
        enter();
        String acceptedBy = TenantContext.runAsPlatform(() -> jdbc.queryForObject(
                "SELECT accepted_by FROM platform.ownership_domain_authority WHERE tenant_id = ? AND domain = 'CORE'", String.class, tenant.getId()));
        enter();
        assertThat(acceptedBy).isEqualTo("approver");

        Summary canonical = reads.forAssets(List.of(owned)).get(0);
        assertThat(canonical.authorityState()).isEqualTo("CANONICAL");
        assertThat(canonical.ownerTeamId()).isEqualTo(payments);
        assertThat(canonical.ownerTeamName()).isEqualTo("Payments");
        assertThat(reads.forAssets(List.of(orphan)).get(0).ownershipStatus()).isEqualTo("UNOWNED");
        assertThat(reads.forFindings(List.of(finding)).get(0).ownerTeamId()).isEqualTo(payments);
        assertThat(reads.filter(Consumer.INVENTORY, payments, null, 10, null)).containsExactly(owned);
        assertThat(reads.filter(Consumer.FINDINGS, null, "OWNED", 10, null)).containsExactly(finding);

        // An AI finding on the same asset belongs to the AI Grid domain, which switches in Release 3: it was not
        // linked to the asset subject and still reads its legacy label, never Unowned, and no canonical filter returns it.
        Summary ai = reads.forFindings(List.of(aiFinding)).get(0);
        assertThat(ai.authorityDomain()).isEqualTo("AI_GRID");
        assertThat(ai.authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        assertThat(ai.ownershipStatus()).isNull();
        assertThat(jdbc.queryForObject("SELECT ownership_subject_id FROM findings WHERE id = ?", UUID.class, aiFinding)).isNull();
        assertThat(reads.filter(Consumer.FINDINGS, null, "UNOWNED", 10, null)).doesNotContain(aiFinding);
        assertThat(reads.coverage(Consumer.INVENTORY).owned()).isEqualTo(1);

        // After the switch, new findings and occurrences wait for the maintenance job; the report keeps showing the
        // backlog that a campaign add or a routed ticket would see as UNOWNED.
        UUID late = finding(owned, "VULNERABILITY");
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, original_filename, status, uploaded_at)"
                + " VALUES (?, ?, 'HOST_INVENTORY', 'inventory.json', 'SUCCESS', now())", upload, owned);
        jdbc.update("INSERT INTO inventory_components (id, component_status, ecosystem, package_name, purl, version, asset_id, sbom_upload_id,"
                + " ingested_at, last_observed_at) VALUES (gen_random_uuid(), 'ACTIVE', 'maven', 'late', 'pkg:maven/test/late@1', '1', ?, ?, now(), now())", owned, upload);
        Qualification backlog = cutover.qualify(Domain.CORE);
        assertThat(backlog.checks()).containsEntry("evidence.linkBacklogOpenFindings", 1L).containsEntry("evidence.linkBacklogOccurrences", 1L);
        maintenance.runForTenant(tenant);
        enter();
        assertThat(jdbc.queryForObject("SELECT ownership_subject_id FROM findings WHERE id = ?", UUID.class, late)).isNotNull();
        assertThat(cutover.qualify(Domain.CORE).checks()).containsEntry("evidence.linkBacklogOpenFindings", 0L);

        // Renaming the team changes the displayed name with no writes to assets or findings.
        teams.renameTeam(payments, "Payments Platform", teams.team(payments).orElseThrow().version(), "admin");
        assertThat(reads.forAssets(List.of(owned)).get(0).ownerTeamName()).isEqualTo("Payments Platform");

        assertThatThrownBy(() -> cutover.transition(Domain.CORE, State.LEGACY, null, "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getReason()).contains("rollback window is closed"));
        // CLOUD_BOM switches in Release 2 (CloudBomCutoverPostgresIntegrationTest), AI_GRID in Release 3 (the AI tests below).
    }

    @Test
    void aiGridQualifyReportsBacklogAndMismatches() {
        cutover.transition(Domain.AI_GRID, State.DARK, null, "admin");
        enter();
        UUID drifted = artifact("Identity Team");
        UUID agreeing = artifact("Payments");
        UUID system = system("sys-1");
        UUID finding = aiFinding(drifted);

        Qualification before = cutover.qualify(Domain.AI_GRID);
        assertThat(before.passed()).isFalse();
        assertThat(before.blockers()).anyMatch(b -> b.startsWith("coreNotCanonical")).anyMatch(b -> b.startsWith("unregisteredAiSubjects")).anyMatch(b -> b.startsWith("aiLinkBacklog"));
        assertThat(before.checks()).containsEntry("evidence.aiUnregisteredSubjects", 3L).containsEntry("evidence.aiLinkBacklogFindings", 1L)
                .containsEntry("evidence.aiCompareMismatches", 0L);

        coreCanonical();
        aiSubjects.registerArtifacts(100);
        aiSubjects.registerSystems(100);
        for (UUID artifact : List.of(drifted, agreeing)) {
            claims.recordClaim(new ClaimRequest(subjectOf("ai_security_artifacts", artifact), payments, null, "SERVICENOW", "SERVICENOW",
                    null, "sn:" + artifact, "1", "sn", Instant.now(), null, null, null, "sn"));
            resolution.resolveSubject(subjectOf("ai_security_artifacts", artifact), "test");
        }
        findingAdapters.linkAiBatch(100);

        Qualification ready = cutover.qualify(Domain.AI_GRID);
        assertThat(ready.passed()).as(String.valueOf(ready.blockers())).isTrue();
        assertThat(ready.checks()).containsEntry("evidence.aiUnregisteredSubjects", 0L).containsEntry("evidence.aiLinkBacklogFindings", 0L)
                .containsEntry("evidence.aiCompareMismatches", 1L).containsEntry("evidence.linkConflictFindings", 0L);
        assertThat(ready.comparison().match()).isEqualTo(1);
        assertThat(ready.comparison().mismatch()).isEqualTo(1);
        assertThat(finding).isNotNull();
        assertThat(system).isNotNull();

        // An anomaly hold in the last 24 hours blocks, even after an admin closed the review item.
        UUID item = reviews.raise("PRODUCER_ANOMALY", "PRODUCER_ANOMALY|AI_GRID|AI_GRID", null, "AI_GRID", java.util.Map.of("wouldChangeOrEnd", 100));
        assertThat(cutover.qualify(Domain.AI_GRID).blockers()).anyMatch(b -> b.startsWith("openProducerAnomalies"));
        reviews.close(item, "RESOLVED", null, "admin");
        assertThat(cutover.qualify(Domain.AI_GRID).blockers()).singleElement().asString().startsWith("recentAiProducerAnomalyHolds");
        jdbc.update("UPDATE ownership_review_item SET last_seen_at = now() - interval '25 hours' WHERE id = ?", item);
        assertThat(cutover.qualify(Domain.AI_GRID).passed()).isTrue();
    }

    @Test
    void aiGridSwitchRequiresPassingHash() {
        assertThatThrownBy(() -> cutover.transition(Domain.AI_GRID, State.CANONICAL, null, "admin")).isInstanceOf(ResponseStatusException.class);
        cutover.transition(Domain.AI_GRID, State.DARK, null, "admin");
        enter();
        UUID artifact = artifact("Payments");
        assertThatThrownBy(() -> cutover.transition(Domain.AI_GRID, State.CANONICAL, cutover.qualify(Domain.AI_GRID).reportHash(), "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getReason()).contains("blockers"));

        coreCanonical();
        aiSubjects.registerArtifacts(100);
        UUID subject = subjectOf("ai_security_artifacts", artifact);
        claims.recordClaim(new ClaimRequest(subject, payments, null, "AI_GRID", "AI_GRID", null, "ai-grid:artifact:" + artifact + ":tag", "1",
                "ai-grid-ownership-1", Instant.now(), null, null, null, "ai-grid-producer"));
        Qualification ready = cutover.qualify(Domain.AI_GRID);
        assertThat(ready.passed()).as(String.valueOf(ready.blockers())).isTrue();
        assertThatThrownBy(() -> cutover.transition(Domain.AI_GRID, State.CANONICAL, "not-the-hash", "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(409));
        jdbc.update("DELETE FROM ownership_resolution_queue");

        cutover.transition(Domain.AI_GRID, State.CANONICAL, ready.reportHash(), "approver");
        enter();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_resolution_queue WHERE subject_id = ?", Integer.class, subject))
                .as("AI claims stop being paused, so their subjects are resolved again").isEqualTo(1);
        String acceptedBy = TenantContext.runAsPlatform(() -> jdbc.queryForObject(
                "SELECT accepted_by FROM platform.ownership_domain_authority WHERE tenant_id = ? AND domain = 'AI_GRID'", String.class, tenant.getId()));
        enter();
        assertThat(acceptedBy).isEqualTo("approver");
        assertThatThrownBy(() -> cutover.transition(Domain.AI_GRID, State.LEGACY, null, "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getReason()).contains("rollback window is closed"));
    }

    @Test
    void aiGridNoGoReturnsToLegacyBeforeAcceptance() {
        cutover.transition(Domain.AI_GRID, State.DARK, null, "admin");
        enter();
        cutover.transition(Domain.AI_GRID, State.LEGACY, null, "admin");
        enter();
        assertThat(cutover.qualify(Domain.AI_GRID).state()).isEqualTo("LEGACY");
        String acceptedBy = TenantContext.runAsPlatform(() -> jdbc.queryForObject(
                "SELECT accepted_by FROM platform.ownership_domain_authority WHERE tenant_id = ? AND domain = 'AI_GRID'", String.class, tenant.getId()));
        enter();
        assertThat(acceptedBy).isNull();
        assertThatThrownBy(() -> cutover.transition(Domain.AI_GRID, State.CANONICAL, null, "admin")).isInstanceOf(ResponseStatusException.class);
    }

    @Test
    void coreAndCloudBomQualificationUnchanged() {
        artifact("Payments");
        for (Domain domain : List.of(Domain.CORE, Domain.CLOUD_BOM)) {
            Qualification q = cutover.qualify(domain);
            assertThat(q.checks().keySet()).noneMatch(k -> k.startsWith("evidence.ai"));
            assertThat(q.checks().keySet()).doesNotContain("unregisteredAiSubjects", "aiLinkBacklog", "recentAiProducerAnomalyHolds");
            assertThat(q.comparison().match() + q.comparison().mismatch() + q.comparison().legacyOnly() + q.comparison().canonicalOnly()
                    + q.comparison().bothEmpty()).as("the comparison still reads assets only").isZero();
        }
    }

    private void coreCanonical() {
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = 'CANONICAL'""", tenant.getId()));
        enter();
    }

    private UUID artifact(String ownerName) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at, owner_name)
                VALUES (?, 'AWS', ?, 'AGENT', 'bedrock-agent', ?, '111111111111', 'us-east-1', now(), now(), ?)""",
                id, "arn:" + id, "agent-" + id.toString().substring(0, 6), ownerName);
        return id;
    }

    private UUID system(String key) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO ai_grid_systems (id, stable_key, name) VALUES (?, ?, ?)", id, key, key);
        return id;
    }

    private UUID aiFinding(UUID artifact) {
        UUID id = finding(null, "AI_POSTURE");
        jdbc.update("INSERT INTO finding_subjects (id, finding_id, subject_type, subject_id, subject_role) VALUES (?, ?, 'ARTIFACT', ?, 'PRIMARY')",
                UUID.randomUUID(), id, artifact);
        return id;
    }

    private UUID subjectOf(String table, UUID id) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM " + table + " WHERE id = ?", UUID.class, id);
    }

    private UUID asset(String identifier, String ownerTeam) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type, owner_team)
                VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST', ?)""", id, identifier, identifier, ownerTeam);
        return id;
    }

    private UUID finding(UUID asset, String kind) {
        UUID id = UUID.randomUUID();
        UUID vulnerability = "VULNERABILITY".equals(kind) ? vulnerability() : null;
        jdbc.update("""
                INSERT INTO findings (id, created_at, creation_source, display_id, matched_by, risk_score, status, updated_at, finding_kind,
                                      asset_id, vulnerability_id)
                VALUES (?, now(), 'MANUAL', ?, 'test', 1.0, 'OPEN', now(), ?, ?, ?)""",
                id, "F-" + id.toString().substring(0, 6), kind, asset, vulnerability);
        return id;
    }

    private UUID vulnerability() {
        UUID id = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'test vulnerability', 'HIGH', false, now(), now())""", id, "CVE-2026-" + (10000 + (int) (Math.random() * 89999))));
        enter();
        return id;
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
