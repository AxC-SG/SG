package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.AnalystDisposition;
import com.prototype.vulnwatch.domain.ApplicabilityState;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * Real-PostgreSQL proof that manual finding creation (CVE workbench "create manual finding") stops stamping the legacy
 * owner group once CORE is canonical, links the finding to its ownership subject instead, and that an optional assignee
 * is recorded as the assignee only, never as an owner.
 */
@PostgresIntegrationTest
class ManualFindingOwnershipPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("manual_finding_ownership");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private FindingWorkflowFacade facade;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID host;
    private UUID component;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        String slug = "manual-own-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        host = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                host, "host-" + host, "host-" + host);
        claims.recordClaim(new ClaimRequest(inventory.subjectForAsset(host).orElseThrow(), payments, null, "SERVICENOW", "SERVICENOW", null,
                "servicenow:cmdb_ci:" + host + ":support_group", "v1", "sn-1", Instant.now(), null, null, null, "test"));
        jdbc.update("""
                INSERT INTO ownership_rules (id, tenant_id, name, condition_json, user_group, execution_order, created_at, updated_at)
                VALUES (?, ?, 'Hosts', '{"logic":"AND","conditions":[{"table":"ASSET","column":"assetType","operator":"is","value":"HOST"}]}',
                        'Legacy Hosts Group', 10, now(), now())""", UUID.randomUUID(), tenant.getId());
        component = component();
        vulnerability = vulnerability();
        enter();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void legacyDomainStillAppliesOwnershipRules() {
        create(null);
        Map<String, Object> row = finding();
        assertThat(row.get("owner_group")).isEqualTo("Legacy Hosts Group");
        assertThat(row.get("ownership_subject_id")).isNull();
    }

    @Test
    void canonicalDomainLinksSubjectAndLeavesOwnerGroupNull() {
        authority("CORE", "CANONICAL");
        create(null);
        Map<String, Object> row = finding();
        assertThat(row.get("owner_group")).isNull();
        assertThat(row.get("ownership_subject_id")).isEqualTo(inventory.subjectForAsset(host).orElseThrow());
    }

    @Test
    void canonicalDomainAlsoSkipsLegacyOwnerWhenAStateRowExists() {
        authority("CORE", "CANONICAL");
        create(null);
        jdbc.update("DELETE FROM finding_events");
        jdbc.update("DELETE FROM findings");
        create(null);
        Map<String, Object> row = finding();
        assertThat(row.get("owner_group")).isNull();
        assertThat(row.get("ownership_subject_id")).isNotNull();
    }

    @Test
    void assigneeMustBeActiveMember() {
        authority("CORE", "CANONICAL");
        UUID inactive = member(tenant, "SUSPENDED");
        UUID otherTenantUser = member(otherTenant(), "ACTIVE");
        assertThatThrownBy(() -> create(inactive)).isInstanceOfSatisfying(ResponseStatusException.class,
                e -> assertThat(e.getStatusCode().value()).isEqualTo(400));
        assertThatThrownBy(() -> create(otherTenantUser)).isInstanceOfSatisfying(ResponseStatusException.class,
                e -> assertThat(e.getStatusCode().value()).isEqualTo(404));
        assertThatThrownBy(() -> create(UUID.randomUUID())).isInstanceOfSatisfying(ResponseStatusException.class,
                e -> assertThat(e.getStatusCode().value()).isEqualTo(404));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings", Integer.class)).isZero();

        UUID active = member(tenant, "ACTIVE");
        create(active);
        assertThat(finding().get("assignee_principal_id")).isEqualTo(active);
    }

    @Test
    void assigneeDoesNotChangeOwnership() {
        authority("CORE", "CANONICAL");
        UUID active = member(tenant, "ACTIVE");
        create(active);
        Map<String, Object> row = finding();
        assertThat(row.get("assignee_principal_id")).isEqualTo(active);
        assertThat(row.get("ownership_subject_id")).isEqualTo(inventory.subjectForAsset(host).orElseThrow());
        assertThat(row.get("owner_group")).isNull();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim", Integer.class)).isEqualTo(1);
    }

    // ----- helpers ------------------------------------------------------------------------------------------

    private void create(UUID assignee) {
        enter();
        facade.createManualFindingsForVulnerability(tenant, vulnerability, "confirmed", "analyst", java.util.List.of(component),
                Map.of(component, ApplicabilityState.APPLICABLE), Map.of(component, AnalystDisposition.IMPACTED), null, null, assignee);
        enter();
    }

    private Map<String, Object> finding() {
        enter();
        return jdbc.queryForMap("SELECT owner_group, ownership_subject_id, assignee_principal_id FROM findings");
    }

    private Vulnerability vulnerability() {
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(com.prototype.vulnwatch.domain.VulnerabilitySource.NVD);
        v.setTitle("Manual finding ownership test CVE");
        v.setDescriptionSnippet("test");
        v.setSeverity("HIGH");
        v.setCvssScore(8.5);
        v.setPublishedAt(Instant.now());
        v.setLastModifiedAt(Instant.now());
        return vulnerabilities.save(v);
    }

    private UUID component() {
        UUID identity = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.software_identities (id, canonical_key, display_name, vendor, created_at, updated_at)
                VALUES (?, ?, 'pkg', 'Vendor', now(), now())""", identity, "pkg-" + identity));
        enter();
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, status, original_filename, uploaded_at) VALUES (?, ?, 'CYCLONEDX', 'SUCCESS', 'b.json', now())",
                upload, host);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO inventory_components (id, tenant_id, component_status, ecosystem, ingested_at, last_observed_at, package_name, purl, version,
                    asset_id, sbom_upload_id, software_identity_id)
                VALUES (?, ?, 'ACTIVE', 'npm', now(), now(), 'pkg', 'pkg:npm/pkg@1.0.0', '1.0.0', ?, ?, ?)""",
                id, tenant.getId(), host, upload, identity);
        return id;
    }

    private Tenant otherTenant() {
        String slug = "manual-other-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        return tenantService.resolveTenantUuid(created.getId());
    }

    private UUID member(Tenant in, String status) {
        UUID user = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> {
            jdbc.update("""
                    INSERT INTO platform.app_users (id, external_subject, email, display_name, status, platform_owner, created_at, updated_at)
                    VALUES (?, ?, ?, 'Analyst', 'ACTIVE', false, now(), now())""", user, user + "@example.test", user + "@example.test");
            jdbc.update("""
                    INSERT INTO platform.tenant_memberships (id, tenant_id, user_id, role, status, created_at, updated_at)
                    VALUES (?, ?, ?, 'SECURITY_ANALYST', ?, now(), now())""", UUID.randomUUID(), in.getId(), user, status);
        });
        enter();
        return user;
    }

    private void authority(String domain, String state) {
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state, accepted_by = 'test', accepted_at = now()""",
                tenant.getId(), domain, state));
        enter();
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
