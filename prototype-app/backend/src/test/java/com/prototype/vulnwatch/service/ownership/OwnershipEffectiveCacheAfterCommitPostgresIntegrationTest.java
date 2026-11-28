package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Consumer;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Coverage;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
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

/**
 * A small ownership change is in the effective cache as soon as it commits, so owner filters and counts show it on the
 * next read with no maintenance pass; a change too broad for the after-commit budget stays queued for the job.
 * The budget is lowered to {@value #MAX_ROWS} rows so the broad case needs only a few subjects.
 */
@PostgresIntegrationTest
class OwnershipEffectiveCacheAfterCommitPostgresIntegrationTest {

    private static final int MAX_ROWS = 4;
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_cache_after_commit");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.effective-cache.immediate-max-rows", () -> String.valueOf(MAX_ROWS));
    }

    @Autowired private OwnershipEffectiveCacheService cache;
    @Autowired private OwnershipSubjectService subjects;
    @Autowired private OwnershipClaimService claims;
    @Autowired private OwnershipMaintenanceJob maintenance;
    @Autowired private OwnershipReadAdapter reads;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID identity;

    @BeforeEach
    void setUp() {
        String slug = "own-commit-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        identity = teams.createTeam("Identity", null, null, "admin").id();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void aManualReassignmentShowsInFiltersAndCountsAsSoonAsItCommits() {
        UUID asset = asset("web-1");
        UUID subject = inventory.subjectForAsset(asset).orElseThrow();
        claims.recordClaim(serviceNow(subject, payments));
        assertThat(reads.filter(Consumer.INVENTORY, payments, null, 10, null)).as("no maintenance pass ran").containsExactly(asset);
        assertThat(reads.coverage(Consumer.INVENTORY)).isEqualTo(new Coverage(1, 0, 0, 0, 0));

        claims.recordClaim(manual(subject, identity));

        assertThat(reads.filter(Consumer.INVENTORY, identity, null, 10, null)).containsExactly(asset);
        assertThat(reads.filter(Consumer.INVENTORY, payments, null, 10, null)).isEmpty();
        assertThat(reads.coverage(Consumer.INVENTORY)).as("nothing reads as refreshing").isEqualTo(new Coverage(1, 0, 0, 0, 0));
        assertThat(reads.forAllAssets().get(asset).ownerTeamName()).isEqualTo("Identity");
        assertThat(cache.backlog().total()).as("nothing is left for the job").isZero();
    }

    @Test
    void aParentChangeRefreshesItsDescendantsWithinTheBudget() {
        UUID app = subject("APPLICATION", "checkout");
        List<UUID> hosts = new ArrayList<>();
        for (int i = 0; i < MAX_ROWS - 1; i++) {
            UUID host = subject("HOST", "web-" + i);
            subjects.setParent(host, app, "admin");
            hosts.add(host);
        }

        claims.recordClaim(serviceNow(app, payments));   // app plus its hosts: MAX_ROWS rows, within the budget

        for (UUID host : hosts) assertCachedTeam(host, payments);
        assertThat(cache.backlog().total()).isZero();
    }

    @Test
    void aChangeBroaderThanTheBudgetIsLeftForTheJob() {
        UUID app = subject("APPLICATION", "checkout");
        List<UUID> hosts = new ArrayList<>();
        for (int i = 0; i < MAX_ROWS; i++) {
            UUID host = subject("HOST", "web-" + i);
            subjects.setParent(host, app, "admin");
            hosts.add(host);
        }

        claims.recordClaim(serviceNow(app, payments));   // app plus its hosts: MAX_ROWS + 1 rows

        assertThat(jdbc.queryForList("SELECT subject_id FROM ownership_cache_invalidation", UUID.class))
                .as("too broad for after commit: still queued, nothing partly refreshed").containsExactly(app);
        for (UUID host : hosts) assertCachedTeam(host, null);

        maintenance.runForTenant(tenant);
        enter();
        for (UUID host : hosts) assertCachedTeam(host, payments);
        assertThat(cache.backlog().total()).isZero();
    }

    @Test
    void aChangeQueuingManySubjectsIsLeftForTheJob() {
        List<UUID> many = new ArrayList<>();
        for (int i = 0; i <= OwnershipEffectiveCacheService.IMMEDIATE_MAX_SUBJECTS; i++) many.add(subject("HOST", "bulk-" + i));
        assertThat(cache.backlog().total()).isZero();

        cache.enqueueAll(many, "TOPOLOGY_CHANGED");

        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_cache_invalidation", Integer.class))
                .isEqualTo(OwnershipEffectiveCacheService.IMMEDIATE_MAX_SUBJECTS + 1);
        maintenance.runForTenant(tenant);
        enter();
        assertThat(cache.backlog().total()).isZero();
    }

    private void assertCachedTeam(UUID subject, UUID team) {
        assertThat(jdbc.queryForObject("SELECT owner_team_id FROM ownership_effective_cache WHERE subject_id = ?", UUID.class, subject))
                .isEqualTo(team);
    }

    private UUID subject(String type, String sourceId) {
        return subjects.register(type, sourceId, null).id();
    }

    private UUID asset(String identifier) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type)
                VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')""", id, identifier, identifier);
        return id;
    }

    private static ClaimRequest serviceNow(UUID subject, UUID team) {
        Instant now = Instant.now();
        return new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, "cmdb_ci:" + subject, "v1", "sn-cmdb-1",
                now, now.plusSeconds(43_200), now.plusSeconds(604_800), null, "servicenow-producer");
    }

    private static ClaimRequest manual(UUID subject, UUID team) {
        return new ClaimRequest(subject, team, null, "MANUAL", "MANUAL", null, "manual:" + subject, UUID.randomUUID().toString(),
                "manual-1", Instant.now(), null, null, "service owner confirmed in review", "admin");
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
