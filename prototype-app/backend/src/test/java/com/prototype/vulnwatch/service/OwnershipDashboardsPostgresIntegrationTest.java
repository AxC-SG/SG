package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Consumer;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Coverage;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.ExceptionTeamRow;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.ExceptionsByTeam;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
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

/** Real-PostgreSQL proof for the ownership dashboards: segmented coverage and exceptions by current owner team (Release 3 F5). */
@PostgresIntegrationTest
class OwnershipDashboardsPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_dashboards");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.inventory", () -> "*");
        registry.add("app.ownership.read-waves.findings", () -> "*");
        registry.add("app.ownership.read-waves.campaigns", () -> "*");
        registry.add("app.ownership.read-waves.tickets", () -> "*");
        registry.add("app.ownership.read-waves.ai", () -> "*");
    }

    @Autowired private OwnershipReadAdapter reads;
    @Autowired private TeamNamespaceService teams;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        String slug = "dash-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", tenant.getId()));
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Dashboard test CVE");
        v.setDescriptionSnippet("test");
        v.setSeverity("HIGH");
        v.setCvssScore(7.0);
        v.setPublishedAt(Instant.now());
        v.setLastModifiedAt(Instant.now());
        vulnerability = vulnerabilities.save(v);
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void coverageSegmentedBySubjectType() {
        UUID team = teams.createTeam("Payments", null, null, "admin").id();
        UUID ownedHost = asset("HOST", "h-owned");
        claim(ownedHost, team);
        asset("HOST", "h-unowned");
        asset("APPLICATION", "app-unowned");

        Coverage hosts = reads.coverage(Consumer.INVENTORY, "HOST", null);
        Coverage apps = reads.coverage(Consumer.INVENTORY, "APPLICATION", null);
        Coverage all = reads.coverage(Consumer.INVENTORY, null, null);

        assertThat(hosts.owned()).isEqualTo(1);
        assertThat(hosts.unowned()).isEqualTo(1);
        assertThat(apps.owned()).isZero();
        assertThat(apps.unowned()).isEqualTo(1);
        assertThat(all.owned()).isEqualTo(1);
        assertThat(all.unowned()).isEqualTo(2);
        assertThat(hosts.authorityState()).isEqualTo("CANONICAL");
    }

    @Test
    void coverageSegmentedByFindingKindAndConsumers() {
        UUID team = teams.createTeam("Payments", null, null, "admin").id();
        UUID host = asset("HOST", "h1");
        claim(host, team);
        finding(host, "OPEN", "VULNERABILITY", null);
        finding(host, "OPEN", "CRYPTO", null);

        assertThat(reads.coverage(Consumer.FINDINGS, null, "VULNERABILITY").owned()).isEqualTo(1);
        assertThat(reads.coverage(Consumer.FINDINGS, null, null).owned()).as("default kind is VULNERABILITY").isEqualTo(1);
        assertThat(reads.coverage(Consumer.CAMPAIGNS, null, "VULNERABILITY").owned()).isEqualTo(1);
        assertThat(reads.coverage(Consumer.TICKETS, null, "VULNERABILITY").owned()).isEqualTo(1);
        // CRYPTO findings belong to CLOUD_BOM, which is not canonical here: legacy state, still counted.
        Coverage crypto = reads.coverage(Consumer.FINDINGS, null, "CRYPTO");
        assertThat(crypto.authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        assertThat(reads.coverage(Consumer.AI, null, null).authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
    }

    @Test
    void exceptionsByTeamCountsCurrentOwnerTimesType() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID platform = teams.createTeam("Platform", null, null, "admin").id();
        UUID a = asset("HOST", "a");
        UUID b = asset("HOST", "b");
        UUID c = asset("HOST", "c");
        claim(a, payments);
        claim(b, platform);
        finding(a, "SUPPRESSED", "VULNERABILITY", "FALSE_POSITIVE");
        finding(a, "SUPPRESSED", "VULNERABILITY", "DEFERRED");
        finding(a, "SUPPRESSED", "VULNERABILITY", null);
        finding(b, "SUPPRESSED", "VULNERABILITY", "ACCEPTED_RISK");
        finding(c, "SUPPRESSED", "VULNERABILITY", "DEFERRED");
        finding(a, "OPEN", "VULNERABILITY", null);

        ExceptionsByTeam result = reads.exceptionsByTeam();

        assertThat(result.authorityState()).isEqualTo("CANONICAL");
        assertThat(result.rows()).extracting(ExceptionTeamRow::teamId, ExceptionTeamRow::exceptionType, ExceptionTeamRow::count)
                .containsExactlyInAnyOrder(
                        org.assertj.core.groups.Tuple.tuple(payments, "FALSE_POSITIVE", 1L),
                        org.assertj.core.groups.Tuple.tuple(payments, "DEFERRED", 2L),
                        org.assertj.core.groups.Tuple.tuple(platform, "ACCEPTED_RISK", 1L),
                        org.assertj.core.groups.Tuple.tuple(null, "DEFERRED", 1L));
        assertThat(result.rows()).filteredOn(r -> payments.equals(r.teamId())).extracting(ExceptionTeamRow::teamName).containsOnly("Payments");
    }

    @Test
    void exceptionsByTeamIsLegacyWhileTheWaveIsNotCanonical() {
        TenantContext.runAsPlatform(() -> jdbc.update("UPDATE platform.ownership_domain_authority SET state = 'LEGACY' WHERE tenant_id = ?", tenant.getId()));
        UUID a = asset("HOST", "a");
        finding(a, "SUPPRESSED", "VULNERABILITY", "DEFERRED");

        ExceptionsByTeam result = reads.exceptionsByTeam();

        assertThat(result.authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        assertThat(result.rows()).isEmpty();
    }

    private UUID asset(String type, String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', ?)",
                id, id.toString(), name, type);
        return inventory.subjectForAsset(id).orElseThrow();
    }

    private void claim(UUID subject, UUID team) {
        claims.recordClaim(new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, "cmdb:" + subject, "v1", "sn",
                Instant.now(), null, null, null, "sn"));
    }

    private void finding(UUID subject, String status, String kind, String exceptionType) {
        UUID asset = jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id, exception_type)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, ?, ?, ?, ?, ?, ?)""",
                id, TenantContext.getCurrentTenantId(), "D-" + id.toString().substring(0, 8), status, kind, asset, subject,
                vulnerability.getId(), exceptionType);
    }
}
