package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.CbomVisibilityDtos.InventoryItem;
import com.prototype.vulnwatch.service.InventoryService;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.cbom.CbomVisibilityService;
import com.prototype.vulnwatch.service.cbom.CbomVisibilityService.InventoryFilter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.OccurrenceTable;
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

/**
 * Real-PostgreSQL proof for cloud and BOM ownership (Phase 0B §2.6, §3.7): cloud claims own subjects without any
 * domain switch, ranked below ServiceNow, and the BOM and CBOM owner filters and per-occurrence assignment.
 */
@PostgresIntegrationTest
class CloudBomOwnershipPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("cloud_bom_ownership");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private OwnershipResolutionService resolution;
    @Autowired private OwnershipSubjectService subjects;
    @Autowired private OwnershipReadAdapter reads;
    @Autowired private ManualAssignmentService assignments;
    @Autowired private OwnershipClaimService claims;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private InventoryService inventoryService;
    @Autowired private CbomVisibilityService cbom;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID identity;

    @BeforeEach
    void setUp() {
        String slug = "cbcut-" + UUID.randomUUID().toString().substring(0, 8);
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
    void cloudClaimsOwnSubjectsAndRankBelowServiceNow() {
        UUID host = host(payments);
        UUID resource = asset("CLOUD_RESOURCE");
        claims.recordClaim(claim(inventory.subjectForAsset(resource).orElseThrow(), identity, "AWS", "CLOUD_TAG", "aws:" + resource));
        claims.recordClaim(claim(inventory.subjectForAsset(host).orElseThrow(), identity, "AWS", "CLOUD_TAG", "aws:" + host));
        resolution.drainQueue(100, "system");

        assertThat(ownerOf(resource)).as("a cloud claim owns a cloud-only resource").isEqualTo(identity);
        assertThat(ownerOf(host)).as("a host's ServiceNow owner outranks a cloud tag").isEqualTo(payments);
    }

    @Test
    void ownerFiltersAndPerOccurrenceAssignmentNeverTouchSiblings() {
        UUID host = host(payments);
        UUID first = component(host, "lodash");
        UUID second = component(host, "requests");
        subjects.registerOccurrences(100);

        assertThat(reads.occurrenceIds(OccurrenceTable.INVENTORY_COMPONENTS, payments, null)).containsExactlyInAnyOrder(first, second);
        assertThat(reads.occurrenceIds(OccurrenceTable.INVENTORY_COMPONENTS, identity, null)).isEmpty();
        assertThatThrownBy(() -> reads.occurrenceIds(OccurrenceTable.INVENTORY_COMPONENTS, null, "MAYBE"))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(400));

        // Assign one occurrence: the preview names its findings, the assignment applies to that row only.
        UUID finding = vulnerabilityFinding(host, first);
        jdbc.update("UPDATE findings SET ownership_subject_id = ? WHERE id = ?", occurrenceOf(first), finding);
        var preview = assignments.preview(occurrenceOf(first), identity);
        assertThat(preview.affectedFindings()).isEqualTo(1);
        assignments.assign(occurrenceOf(first), "COMPONENT_OCCURRENCE", identity, "Owned by identity", null, "k1", "admin", null);
        assertThat(reads.occurrenceIds(OccurrenceTable.INVENTORY_COMPONENTS, identity, null)).containsExactly(first);
        assertThat(reads.occurrenceIds(OccurrenceTable.INVENTORY_COMPONENTS, payments, null)).containsExactly(second);
        assertThat(reads.occurrenceIds(OccurrenceTable.INVENTORY_COMPONENTS, null, "UNOWNED")).isEmpty();

        // The paged BOM list takes the same filter.
        var page = inventoryService.listComponentsPage(tenant, null, null, null, null, null, null, identity, null, 0, 25);
        assertThat(page.items()).extracting(i -> i.id()).containsExactly(first);
        assertThat(inventoryService.listComponentsPage(tenant, null, null, null, null, null, null, null, "UNOWNED", 0, 25).items()).isEmpty();
    }

    @Test
    void theCbomInventoryFiltersByOccurrenceOwner() {
        UUID host = host(null);
        UUID owned = cbomComponent(host, "fp-owned", true);
        UUID orphan = cbomComponent(host, "fp-orphan", false);
        claims.recordClaim(claim(subjectOfCbom(owned), payments, "SERVICENOW", "SERVICENOW", "cbom-" + owned));

        assertThat(ids(cbom.inventory(tenant, filter(payments, null), 0, 50).items())).containsExactly(owned);
        assertThat(ids(cbom.inventory(tenant, filter(null, "UNOWNED"), 0, 50).items())).containsExactly(orphan);
        assertThat(ids(cbom.inventory(tenant, filter(null, null), 0, 50).items())).containsExactlyInAnyOrder(owned, orphan);
    }

    // ----- helpers ------------------------------------------------------------------------------------------

    private static InventoryFilter filter(UUID team, String status) {
        return new InventoryFilter(null, null, null, null, null, null, null, null, null, false, team, status);
    }

    private static List<UUID> ids(List<InventoryItem> items) {
        return items.stream().map(InventoryItem::id).toList();
    }

    private UUID host(UUID team) {
        UUID id = asset("HOST");
        if (team != null) claims.recordClaim(claim(inventory.subjectForAsset(id).orElseThrow(), team, "SERVICENOW", "SERVICENOW", "ci-" + id));
        return id;
    }

    private UUID asset(String type) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', ?)",
                id, "a-" + id, "a-" + id, type);
        inventory.subjectForAsset(id);
        return id;
    }

    private UUID component(UUID asset, String name) {
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, status, original_filename, uploaded_at) VALUES (?, ?, 'CYCLONEDX', 'SUCCESS', 'b.json', now())",
                upload, asset);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO inventory_components (id, tenant_id, component_status, ecosystem, ingested_at, last_observed_at, package_name, purl, version, asset_id, sbom_upload_id)
                VALUES (?, ?, 'ACTIVE', 'npm', now(), now(), ?, ?, '1.0.0', ?, ?)""", id, tenant.getId(), name, "pkg:npm/" + name + "@1.0.0", asset, upload);
        return id;
    }

    private UUID cbomComponent(UUID asset, String fingerprint, boolean withSubject) {
        UUID record = UUID.randomUUID();
        jdbc.update("INSERT INTO bom_ingestion_records (id, bom_type) VALUES (?, 'CBOM')", record);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO cbom_components (id, source_bom_id, component_fingerprint, name, asset_type, asset_id)
                VALUES (?, ?, ?, 'TLS key', 'KEY', ?)""", id, record, fingerprint, asset);
        if (withSubject) {
            UUID subject = subjects.register("COMPONENT_OCCURRENCE", "crypto:" + fingerprint, "asset:" + asset).id();
            jdbc.update("UPDATE cbom_components SET ownership_subject_id = ? WHERE id = ?", subject, id);
        }
        return id;
    }

    private UUID vulnerabilityFinding(UUID asset, UUID component) {
        UUID vulnerability = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Cutover fixture', 'HIGH', false, now(), now())""", vulnerability, "CVE-2026-" + (10000 + (int) (Math.random() * 89999))));
        enter();
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score,
                    status, finding_kind, vulnerability_id, asset_id, component_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 7.0, 0.9, 'OPEN', 'VULNERABILITY', ?, ?, ?)""",
                id, tenant.getId(), "F-" + id.toString().substring(0, 8), vulnerability, asset, component);
        jdbc.update("UPDATE findings SET ownership_subject_id = (SELECT ownership_subject_id FROM assets WHERE id = ?) WHERE id = ?", asset, id);
        return id;
    }

    private UUID occurrenceOf(UUID component) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM inventory_components WHERE id = ?", UUID.class, component);
    }

    private UUID subjectOfCbom(UUID component) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM cbom_components WHERE id = ?", UUID.class, component);
    }

    private UUID ownerOf(UUID asset) {
        return jdbc.query("SELECT e.owner_team_id FROM ownership_effective_assignment e JOIN assets a ON a.ownership_subject_id = e.subject_id WHERE a.id = ?",
                rs -> rs.next() ? rs.getObject(1, UUID.class) : null, asset);
    }

    private ClaimRequest claim(UUID subject, UUID team, String sourceKind, String priorityClass, String ref) {
        return new ClaimRequest(subject, team, null, sourceKind, priorityClass, null, sourceKind.toLowerCase() + ":" + ref, "v1",
                "test-1", Instant.now(), null, null, null, "test");
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
