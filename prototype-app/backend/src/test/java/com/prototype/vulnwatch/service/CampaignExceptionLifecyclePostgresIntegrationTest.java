package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.CampaignExceptionStatus;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignCreateRequest;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignExceptionRequest;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignExceptionStatusUpdateRequest;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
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
 * Real-PostgreSQL proof of the campaign exception lifecycle (Phase 0C §3.5): a future-only {@code expiresAt}, the expiry
 * job that moves APPROVED rows past their expiry to EXPIRED (the member returns to its open outcome, the ledger is
 * untouched), and the job failing closed without an explicit tenant context. The migration guard is covered by
 * {@code CampaignExceptionLifecycleMigrationPostgresIntegrationTest}.
 */
@PostgresIntegrationTest
class CampaignExceptionLifecyclePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("campaign_exception_lifecycle");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private CampaignService campaigns;
    @Autowired private CampaignExceptionExpiryJob expiryJob;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID host;
    private String cve;
    private UUID vulnerability;

    @BeforeEach
    void setUp() {
        String slug = "excl-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        enter();
        vulnerability = UUID.randomUUID();
        cve = "CVE-2026-" + (10000 + (int) (Math.random() * 89999));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Lifecycle fixture', 'HIGH', false, now(), now())""", vulnerability, cve));
        enter();
        host = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                host, "host-" + host, "host-" + host);
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("analyst", "n/a",
                List.of(new SimpleGrantedAuthority("ROLE_SECURITY_ANALYST"))));
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    void approvedExceptionExpiresAndMemberReturnsToOpen() {
        UUID finding = finding();
        UUID campaign = createCampaign();
        Instant soon = Instant.now().plus(1, ChronoUnit.DAYS);
        UUID exception = campaigns.addException(tenant, campaign,
                new CampaignExceptionRequest(finding, null, "Freeze", "Secret justification text", null, soon), "analyst").id();
        enter();
        assertThat(campaigns.updateExceptionStatus(tenant, campaign, exception,
                new CampaignExceptionStatusUpdateRequest(CampaignExceptionStatus.APPROVED), "approver")).isNotNull();
        enter();
        assertThat(outcome(campaign, finding)).isEqualTo("CAMPAIGN_EXCEPTED");
        long membersBefore = memberCount(campaign);

        // Not yet expired: the job leaves it alone.
        assertThat(expiryJob.expireForTenant(tenant)).isZero();
        enter();
        assertThat(exceptionStatus(exception)).isEqualTo("APPROVED");

        // Time passes (the API refuses a past expiry, so move the stored value).
        jdbc.update("UPDATE campaign_exceptions SET expires_at = now() - interval '1 minute' WHERE id = ?", exception);
        assertThat(expiryJob.expireForTenant(tenant)).isEqualTo(1);
        enter();
        assertThat(exceptionStatus(exception)).isEqualTo("EXPIRED");
        assertThat(outcome(campaign, finding)).isEqualTo("OPEN");
        assertThat(memberCount(campaign)).as("the ledger is untouched").isEqualTo(membersBefore);
        List<String> bodies = jdbc.queryForList("SELECT body FROM campaign_activities WHERE campaign_id = ? AND activity_type = 'EXCEPTION_EXPIRED'", String.class, campaign);
        assertThat(bodies).hasSize(1);
        assertThat(bodies.get(0)).doesNotContain("Secret justification").doesNotContain("Freeze");

        assertThat(expiryJob.expireForTenant(tenant)).as("idempotent").isZero();
    }

    @Test
    void expiryJobWithoutTenantContextFailsClosed() {
        UUID finding = finding();
        UUID campaign = createCampaign();
        UUID exception = campaigns.addException(tenant, campaign,
                new CampaignExceptionRequest(finding, null, "Freeze", "Window", null, Instant.now().plus(1, ChronoUnit.DAYS)), "analyst").id();
        enter();
        jdbc.update("UPDATE campaign_exceptions SET status = 'APPROVED', expires_at = now() - interval '1 minute' WHERE id = ?", exception);

        TenantContext.clear();
        assertThatThrownBy(() -> expiryJob.expireInCurrentTenant()).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("explicit tenant context");
        TenantContext.runAsPlatform(() -> assertThatThrownBy(() -> expiryJob.expireInCurrentTenant()).isInstanceOf(IllegalStateException.class));

        enter();
        assertThat(exceptionStatus(exception)).as("nothing was expired").isEqualTo("APPROVED");
    }

    @Test
    void expiresAtInPastRejected() {
        UUID finding = finding();
        UUID campaign = createCampaign();
        for (Instant bad : List.of(Instant.now().minus(1, ChronoUnit.HOURS), Instant.now())) {
            assertThatThrownBy(() -> campaigns.addException(tenant, campaign,
                    new CampaignExceptionRequest(finding, null, "Freeze", "Window", null, bad), "analyst"))
                    .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(400));
        }
        enter();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM campaign_exceptions", Integer.class)).isZero();
    }

    @Test
    void memberSearchFiltersOnTheServerAndPages() {
        UUID first = finding();
        UUID second = finding();
        UUID campaign = createCampaign();
        String display = jdbc.queryForObject("SELECT display_id FROM findings WHERE id = ?", String.class, first);
        assertThat(campaigns.members(tenant, campaign, null, true, null, null, null, display.toLowerCase(), null, 50).items())
                .extracting(m -> m.findingId()).containsExactly(first);
        assertThat(campaigns.members(tenant, campaign, null, true, null, null, null, "100%_", null, 50).items()).isEmpty();
        var page = campaigns.members(tenant, campaign, null, true, null, null, null, "F-", null, 1);
        assertThat(page.items()).hasSize(1);
        assertThat(page.nextCursor()).isNotNull();
        assertThat(campaigns.members(tenant, campaign, null, true, null, null, null, "F-", page.nextCursor(), 1).items())
                .extracting(m -> m.findingId()).doesNotContain(page.items().get(0).findingId()).isNotEmpty();
        assertThat(second).isNotNull();
    }

    // ----- helpers ------------------------------------------------------------------------------------------

    private UUID createCampaign() {
        UUID id = campaigns.create(tenant, new CampaignCreateRequest("Lifecycle", null, List.of(cve), null, null, null, null, false, List.of(), List.of(), null,
                null, null), "analyst").summary().id();
        enter();
        return id;
    }

    private UUID finding() {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score,
                    status, finding_kind, vulnerability_id, asset_id, ownership_subject_id)
                SELECT ?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 7.0, 0.9, 'OPEN', 'VULNERABILITY', ?, a.id, a.ownership_subject_id
                  FROM assets a WHERE a.id = ?""",
                id, tenant.getId(), "F-" + id.toString().substring(0, 8), vulnerability, host);
        return id;
    }

    private String outcome(UUID campaign, UUID finding) {
        return campaigns.members(tenant, campaign, null, true, null, null, null, null, 50).items().stream()
                .filter(m -> m.findingId().equals(finding)).findFirst().orElseThrow().outcome();
    }

    private long memberCount(UUID campaign) {
        enter();
        Long n = jdbc.queryForObject("SELECT count(*) FROM campaign_findings WHERE campaign_id = ?", Long.class, campaign);
        return n == null ? 0 : n;
    }

    private String exceptionStatus(UUID exception) {
        return jdbc.queryForObject("SELECT status FROM campaign_exceptions WHERE id = ?", String.class, exception);
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
