package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.dto.FindingQueueDefinitionResponse;
import com.prototype.vulnwatch.dto.FindingQueueUpsertRequest;
import com.prototype.vulnwatch.dto.FindingsFilter;
import com.prototype.vulnwatch.domain.PersonalFindingQueue;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.PersonalFindingQueueRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipEffectiveCacheService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * Real-PostgreSQL proof for Ownership Release 3 F3 (findings wave on): saved queues filter by owner team. Saving a
 * queue with a free-text owner key is a 400 that names the field; a stored queue that still has one resolves without it
 * and warns; a team queue survives a rename because it stores the stable team ID.
 */
@PostgresIntegrationTest
class FindingQueueOwnershipPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("finding_queue_owner");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.findings", () -> "*");
        registry.add("app.ownership.effective-cache.enabled", () -> "true");
    }

    @Autowired private PersonalFindingQueueService personalQueues;
    @Autowired private FindingQueueResolutionService resolution;
    @Autowired private FindingProjectionQueryService projection;
    @Autowired private PersonalFindingQueueRepository queueRepository;
    @Autowired private AppUserRepository users;
    @Autowired private OwnershipEffectiveCacheService cache;
    @Autowired private com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter inventory;
    @Autowired private com.prototype.vulnwatch.service.ownership.OwnershipClaimService claims;
    @Autowired private com.prototype.vulnwatch.service.ownership.TeamNamespaceService teams;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private Vulnerability vulnerability;
    private AppUser user;

    @BeforeEach
    void setUp() {
        String slug = "fqo-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'CORE', 'CANONICAL', 'test', now(), 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state""", tenant.getId()));
        enter();
        // With no security context the actor is the default user, so the queues belong to this user.
        user = users.findByExternalSubject("local-analyst").orElseGet(() -> {
            AppUser u = new AppUser();
            u.setExternalSubject("local-analyst");
            u.setEmail("local-analyst@example.test");
            u.setDisplayName("Local Analyst");
            u.setStatus("ACTIVE");
            return users.save(u);
        });
        Vulnerability v = new Vulnerability();
        v.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 6));
        v.setSource(VulnerabilitySource.NVD);
        v.setTitle("Queue owner test CVE");
        v.setDescriptionSnippet("test");
        v.setSeverity("HIGH");
        v.setCvssScore(8.5);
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
    void saveWithOwnerGroupRejectedWhenCanonical() {
        assertThatThrownBy(() -> personalQueues.createQueue(tenant, request("By group", filter("Payments", null, null, null))))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> {
                    assertThat(e.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
                    assertThat(e.getReason()).contains("ownerGroup");
                });
        assertThatThrownBy(() -> personalQueues.createQueue(tenant, request("By support", filter(null, "Service Desk", null, null))))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> {
                    assertThat(e.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
                    assertThat(e.getReason()).contains("supportGroup");
                });
        // An update is held to the same rule.
        FindingQueueDefinitionResponse ok = personalQueues.createQueue(tenant, request("By team", filter(null, null, UUID.randomUUID(), "OWNED")));
        assertThatThrownBy(() -> personalQueues.updateQueue(tenant, ok.key(), request("By team", filter("Payments", null, null, null))))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST));
        assertThat(queueRepository.findAll()).extracting(PersonalFindingQueue::getTitle)
                .as("a rejected save stores nothing").contains("By team").doesNotContain("By group", "By support");
    }

    @Test
    void legacyKeyIgnoredWithWarning() throws Exception {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID owned = finding(ownedHost(payments), "Payments Ops");
        UUID unowned = finding(host(), "Other Group");
        cache.expandBatch(100);

        // A queue stored before the cutover: seeded directly, as the save path now refuses it.
        PersonalFindingQueue stored = new PersonalFindingQueue();
        stored.setTenant(tenant);
        stored.setOwnerUser(user);
        stored.setQueueKey("legacy-owner");
        stored.setTitle("Legacy owner");
        stored.setFilterJson(new ObjectMapper().writeValueAsString(filter("Payments Ops", "Service Desk", null, null)));
        stored.touch();
        stored = queueRepository.save(stored);
        String ref = "personal:" + stored.getId();

        FindingQueueResolutionService.Resolution resolved = resolution.resolve(ref, null);
        assertThat(resolved.warnings()).containsExactly("LEGACY_OWNER_FILTER_IGNORED");
        assertThat(resolved.filter().ownerGroup()).isNull();
        assertThat(resolved.filter().supportGroup()).isNull();
        // It does not match by free text: both findings are listed, whatever their owner_group.
        assertThat(projection.queryPage(tenant, resolved.filter(), null, 50).findingIds()).containsExactlyInAnyOrder(owned, unowned);
        // The queue's own response reports the same and no longer carries the legacy keys.
        FindingQueueDefinitionResponse response = personalQueues.getQueue(tenant, ref, null);
        assertThat(response.warnings()).containsExactly("LEGACY_OWNER_FILTER_IGNORED");
        assertThat(response.filter().ownerGroup()).isNull();
    }

    @Test
    void ownerTeamQueueSurvivesTeamRename() {
        UUID payments = teams.createTeam("Payments", null, null, "admin").id();
        UUID owned = finding(ownedHost(payments), null);
        finding(host(), null);
        cache.expandBatch(100);

        FindingQueueDefinitionResponse saved = personalQueues.createQueue(tenant, request("Payments queue", filter(null, null, payments, "OWNED")));
        assertThat(saved.warnings()).isEmpty();
        assertThat(saved.filter().ownerTeamId()).isEqualTo(payments);
        assertThat(projection.queryPage(tenant, resolution.resolve(saved.key(), null).filter(), null, 50).findingIds()).containsExactly(owned);

        jdbc.update("UPDATE team SET name = 'Payments Platform' WHERE id = ?", payments);
        FindingQueueResolutionService.Resolution after = resolution.resolve(saved.key(), null);
        assertThat(after.warnings()).isEmpty();
        assertThat(after.filter().ownerTeamId()).as("the queue stores the stable ID, not the name").isEqualTo(payments);
        assertThat(projection.queryPage(tenant, after.filter(), null, 50).findingIds()).containsExactly(owned);
        assertThat(personalQueues.getQueue(tenant, saved.key(), null).matchingCount()).isEqualTo(1L);
    }

    // ---------------------------------------------------------------------------------------------------------

    private FindingQueueUpsertRequest request(String title, FindingsFilter filter) {
        return new FindingQueueUpsertRequest(title, null, filter, null, null, false);
    }

    private FindingsFilter filter(String ownerGroup, String supportGroup, UUID teamId, String status) {
        return new FindingsFilter(null, null, null, null, null, null, null, null, null, null, null, null, ownerGroup, null, null, null, null,
                null, supportGroup, null, null, null, null, null, null, null, null, teamId, status);
    }

    private UUID host() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, id.toString(), id.toString());
        return inventory.subjectForAsset(id).orElseThrow();
    }

    private UUID ownedHost(UUID team) {
        UUID subject = host();
        claims.recordClaim(new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, "cmdb:" + subject, "v1", "sn",
                Instant.now(), null, null, null, "sn"));
        return subject;
    }

    private UUID finding(UUID subject, String ownerGroup) {
        UUID asset = jdbc.queryForObject("SELECT id FROM assets WHERE ownership_subject_id = ?", UUID.class, subject);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, ownership_subject_id, vulnerability_id, owner_group)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'TEST', 5.0, 1.0, 'OPEN', 'VULNERABILITY', ?, ?, ?, ?)""",
                id, tenant.getId(), "S-" + id.toString().substring(0, 8), asset, subject, vulnerability.getId(), ownerGroup);
        return id;
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
