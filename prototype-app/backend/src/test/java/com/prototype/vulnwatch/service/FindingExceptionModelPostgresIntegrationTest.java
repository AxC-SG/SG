package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingCloseReason;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignCreateRequest;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.ownership.FindingSubjectAdapterRegistry;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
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
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Real-PostgreSQL proof for the finding exception type (Ownership Release 3 B1, decision D2): a false positive is
 * {@code exception_type = FALSE_POSITIVE} on a SUPPRESSED finding, the type never survives leaving SUPPRESSED, and the
 * campaign outcome SQL agrees with the Java classifier for every status, reason and type.
 */
@PostgresIntegrationTest
class FindingExceptionModelPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("finding_exception_model");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private CampaignService campaigns;
    @Autowired private FindingSubjectAdapterRegistry findingSubjects;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipClaimService claims;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private CanonicalSuppressionMutationService mutations;
    @Autowired private FindingRepository findings;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID vulnerability;
    private String cve;

    @BeforeEach
    void setUp() {
        String slug = "exc-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        authority("CORE", "CANONICAL");
        authority("CLOUD_BOM", "DARK");
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        vulnerability = UUID.randomUUID();
        cve = "CVE-2026-" + (10000 + (int) (Math.random() * 89999));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Exception fixture', 'HIGH', false, now(), now())""", vulnerability, cve));
        enter();
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("analyst", "n/a",
                List.of(new SimpleGrantedAuthority("ROLE_SECURITY_ANALYST"))));
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void exceptionTypeRequiresSuppressedStatus() {
        UUID open = insertFinding(ownedHost(), "OPEN", null, null);
        assertThatThrownBy(() -> jdbc.update("UPDATE findings SET exception_type = 'FALSE_POSITIVE' WHERE id = ?", open))
                .isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("findings_exception_type_status_check");
        UUID suppressed = insertFinding(ownedHost(), "SUPPRESSED", null, null);
        assertThat(jdbc.update("UPDATE findings SET exception_type = 'ACCEPTED_RISK' WHERE id = ?", suppressed)).isEqualTo(1);
        assertThatThrownBy(() -> jdbc.update("UPDATE findings SET exception_type = 'WONTFIX' WHERE id = ?", suppressed))
                .isInstanceOf(DataIntegrityViolationException.class);
        // The type cannot outlive SUPPRESSED when a raw status change leaves it behind.
        assertThatThrownBy(() -> jdbc.update("UPDATE findings SET status = 'RESOLVED' WHERE id = ?", suppressed))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void reopenClearsExceptionType() {
        UUID id = insertFinding(ownedHost(), "OPEN", null, null);
        suppress(id, FindingExceptionType.FALSE_POSITIVE);
        assertThat(typeOf(id)).isEqualTo("FALSE_POSITIVE");
        assertThat(jdbc.queryForObject("SELECT exception_type FROM finding_events WHERE finding_id = ? AND event_type = 'SUPPRESSED'",
                String.class, id)).isEqualTo("FALSE_POSITIVE");

        Finding finding = findings.findById(id).orElseThrow();
        mutations.reopen(finding, "analyst", "REOPENED", "Reopened");
        findings.save(finding);
        assertThat(typeOf(id)).isNull();
        assertThat(jdbc.queryForObject("SELECT status FROM findings WHERE id = ?", String.class, id)).isEqualTo("OPEN");
    }

    @Test
    void clearMetadataClearsTheTypeAndLeavingSuppressedNeverViolatesTheCheck() {
        UUID id = insertFinding(ownedHost(), "OPEN", null, null);
        suppress(id, FindingExceptionType.ACCEPTED_RISK);
        Finding finding = findings.findById(id).orElseThrow();
        mutations.clearMetadata(finding, "analyst", "SUPPRESSION_CLEARED", "Cleared");
        findings.save(finding);
        assertThat(typeOf(id)).isNull();

        // A status change that bypasses the mutation service (e.g. a recompute auto-closing the finding) also drops the type.
        UUID other = insertFinding(ownedHost(), "OPEN", null, null);
        suppress(other, FindingExceptionType.DEFERRED);
        Finding closing = findings.findById(other).orElseThrow();
        closing.setStatus(com.prototype.vulnwatch.domain.FindingStatus.RESOLVED);
        findings.save(closing);
        assertThat(typeOf(other)).isNull();
    }

    @Test
    void sevenArgSuppressIsDeferredAndCopySuppressionCopiesTheType() {
        UUID host = ownedHost();
        UUID a = insertFinding(host, "OPEN", null, null);
        Finding finding = findings.findById(a).orElseThrow();
        mutations.suppress(finding, "reason", null, null, null, SuppressionMutationSource.DIRECT_TENANT_ADMIN, "analyst");
        findings.save(finding);
        assertThat(typeOf(a)).isEqualTo("DEFERRED");

        UUID source = insertFinding(host, "OPEN", null, null);
        suppress(source, FindingExceptionType.FALSE_POSITIVE);
        UUID target = insertFinding(host, "OPEN", null, null);
        Finding copy = findings.findById(target).orElseThrow();
        mutations.copySuppression(findings.findById(source).orElseThrow(), copy, "analyst");
        findings.save(copy);
        assertThat(typeOf(target)).isEqualTo("FALSE_POSITIVE");
    }

    @Test
    void sevenArgReSuppressKeepsTheExistingType() {
        UUID id = insertFinding(ownedHost(), "OPEN", null, null);
        suppress(id, FindingExceptionType.FALSE_POSITIVE);
        Finding finding = findings.findById(id).orElseThrow();
        mutations.suppress(finding, "edited reason", Instant.now().plusSeconds(86_400), null, null,
                SuppressionMutationSource.DIRECT_TENANT_ADMIN, "analyst");
        findings.save(finding);
        assertThat(typeOf(id)).isEqualTo("FALSE_POSITIVE");
        assertThat(jdbc.queryForObject("SELECT suppression_reason FROM findings WHERE id = ?", String.class, id)).isEqualTo("edited reason");
    }

    @Test
    void campaignFalsePositiveBucketCountsFalsePositive() {
        UUID host = ownedHost();
        UUID falsePositive = insertFinding(host, "OPEN", null, null);
        UUID accepted = insertFinding(host, "OPEN", null, null);
        UUID deferred = insertFinding(host, "OPEN", null, null);
        UUID open = insertFinding(host, "OPEN", null, null);
        UUID campaign = campaigns.create(tenant, new CampaignCreateRequest("Exceptions", null, null,
                List.of(falsePositive, accepted, deferred, open), null, null, null, null, null, null, null, null, null), "analyst").summary().id();
        enter();

        suppress(falsePositive, FindingExceptionType.FALSE_POSITIVE);
        suppress(accepted, FindingExceptionType.ACCEPTED_RISK);
        suppress(deferred, FindingExceptionType.DEFERRED);

        var outcomes = campaigns.getDetail(tenant, campaign).summary().outcomes();
        assertThat(outcomes).containsEntry("FALSE_POSITIVE", 1L).containsEntry("ACCEPTED_RISK", 1L)
                .containsEntry("SUPPRESSED", 1L).containsEntry("OPEN", 1L);
        assertThat(campaigns.members(tenant, campaign, List.of("FALSE_POSITIVE"), true, null, null, null, null, 50).items())
                .extracting(i -> i.findingId()).containsExactly(falsePositive);
    }

    /** The SQL CASE is only evaluable in PostgreSQL, so the SQL-versus-Java comparison lives here. */
    @Test
    void sqlAndJavaAgreeForEveryCombination() {
        List<String> reasons = new ArrayList<>();
        reasons.add(null);
        for (FindingCloseReason reason : FindingCloseReason.values()) reasons.add(reason.name());
        List<String> types = new ArrayList<>();
        types.add(null);
        for (FindingExceptionType type : FindingExceptionType.values()) types.add(type.name());
        String sql = "SELECT " + CampaignOutcomeClassifier.sql("v.s", "v.r", "v.t", "v.e", "v.o")
                + " FROM (SELECT ?::text AS s, ?::text AS r, ?::text AS t, ?::boolean AS e, ?::boolean AS o) v";
        int combinations = 0;
        for (String status : List.of("OPEN", "RESOLVED", "SUPPRESSED", "AUTO_CLOSED")) {
            for (String reason : reasons) {
                for (String type : types) {
                    for (boolean excepted : new boolean[] { false, true }) {
                        for (boolean reopened : new boolean[] { false, true }) {
                            String label = status + "/" + reason + "/" + type + "/" + excepted + "/" + reopened;
                            assertThat(jdbc.queryForObject(sql, String.class, status, reason, type, excepted, reopened)).as(label)
                                    .isEqualTo(CampaignOutcomeClassifier.classify(status, reason, type, excepted, reopened).name());
                            combinations++;
                        }
                    }
                }
            }
        }
        assertThat(combinations).isEqualTo(4 * reasons.size() * types.size() * 4);
    }

    // ----- helpers ------------------------------------------------------------------------------------------

    private void suppress(UUID id, FindingExceptionType type) {
        Finding finding = findings.findById(id).orElseThrow();
        mutations.suppress(finding, type, "because", null, null, null, SuppressionMutationSource.DIRECT_TENANT_ADMIN, "analyst");
        findings.save(finding);
    }

    private String typeOf(UUID id) {
        return jdbc.queryForObject("SELECT exception_type FROM findings WHERE id = ?", String.class, id);
    }

    private UUID ownedHost() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, "host-" + id, "host-" + id);
        claims.recordClaim(new ClaimRequest(inventory.subjectForAsset(id).orElseThrow(), payments, null, "SERVICENOW", "SERVICENOW", null,
                "servicenow:cmdb_ci:ci-" + id + ":support_group", "v1", "servicenow-cmdb-1", Instant.now(), null, null, null, "test"));
        return id;
    }

    private UUID insertFinding(UUID asset, String status, FindingCloseReason reason, String type) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status, closed_reason,
                    finding_kind, vulnerability_id, asset_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 7.0, 0.9, ?, ?, 'VULNERABILITY', ?, ?)""",
                id, tenant.getId(), "F-" + id.toString().substring(0, 8), status, reason == null ? null : reason.name(), vulnerability, asset);
        findingSubjects.subjectForFinding(id);
        return id;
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
