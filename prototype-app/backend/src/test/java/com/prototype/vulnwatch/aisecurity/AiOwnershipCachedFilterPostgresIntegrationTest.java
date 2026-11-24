package com.prototype.vulnwatch.aisecurity;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.aisecurity.service.AiGridOwnerAssignmentService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.AiSubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipEffectiveCacheService;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Consumer;
import com.prototype.vulnwatch.service.ownership.OwnershipResolutionService;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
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

/**
 * Release 3 F7: with the effective cache on, the AI inventory owner filters and AI coverage read the cache (the live
 * walk missed the §13 budgets at 250,000 artifacts) and give the same answers as the live path: a team match, OWNED,
 * CONFLICT, UNOWNED including unlinked artifacts, and a linked artifact whose cache entry is not built yet counted as
 * refreshing and matched by no team or status.
 */
@PostgresIntegrationTest
class AiOwnershipCachedFilterPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ai_owner_cached_filter");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.ai", () -> "*");
        registry.add("app.ownership.effective-cache.enabled", () -> "true");
    }

    @Autowired private AiGridOwnerAssignmentService owners;
    @Autowired private AiSecurityApiService artifactApi;
    @Autowired private AiSubjectAdapter aiSubjects;
    @Autowired private OwnershipResolutionService resolution;
    @Autowired private OwnershipClaimService claims;
    @Autowired private OwnershipEffectiveCacheService cache;
    @Autowired private OwnershipReadAdapter reads;
    @Autowired private TeamNamespaceService teams;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID payments;
    private UUID platform;

    @BeforeEach
    void setUp() {
        String slug = "ai-cache-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        enter();
        payments = teams.createTeam("Payments", null, null, "admin").id();
        platform = teams.createTeam("Platform", null, null, "admin").id();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("admin", "n/a", List.of(new SimpleGrantedAuthority("ROLE_TENANT_ADMIN"))));
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    @Test
    void cachedAiFiltersAndCoverageMatchTheLiveAnswers() {
        assertThat(cache.enabled()).isTrue();
        UUID owned = artifact("owned");
        UUID conflicted = artifact("conflicted");
        UUID unowned = artifact("unowned");
        UUID notCached = artifact("not-cached");
        aiSubjects.registerArtifacts(100);
        UUID unlinked = artifact("unlinked");
        authority("CANONICAL");
        enter();

        owners.putOwner(tenant, owned, null, payments, "assigned", "key-" + owned, "admin");
        for (UUID team : List.of(payments, platform)) {
            claims.recordClaim(new OwnershipClaimService.ClaimRequest(subjectOf(conflicted), team, null, "SERVICENOW", "SERVICENOW", null,
                    "cmdb:" + conflicted + ":" + team, "v1", "sn", java.time.Instant.now(), null, null, null, "sn"));
        }
        for (UUID artifact : List.of(owned, conflicted, unowned, notCached)) resolution.resolveSubject(subjectOf(artifact), "test");
        enter();
        buildCacheExcept(subjectOf(notCached));

        assertThat(summaryIds(payments, null)).containsExactly(owned);
        assertThat(summaryIds(payments, "OWNED")).containsExactly(owned);
        assertThat(summaryIds(platform, null)).isEmpty();
        assertThat(summaryIds(null, "OWNED")).containsExactly(owned);
        assertThat(summaryIds(null, "CONFLICT")).containsExactly(conflicted);
        assertThat(summaryIds(null, "UNOWNED")).containsExactlyInAnyOrder(unowned, unlinked);

        OwnershipReadAdapter.Coverage coverage = reads.coverage(Consumer.AI);
        assertThat(coverage.authorityState()).isEqualTo("CANONICAL");
        assertThat(List.of(coverage.owned(), coverage.unowned(), coverage.conflict(), coverage.unlinked(), coverage.refreshing()))
                .as("owned, unowned, conflict, unlinked, refreshing").containsExactly(1L, 1L, 1L, 1L, 1L);
    }

    private List<UUID> summaryIds(UUID team, String status) {
        return artifactApi.artifactSummaries(tenant, null, null, null, null, null, null, null, null, null, team, status, 0, 50).items()
                .stream().map(AiSecurityApiService.ArtifactSummaryResponse::id).toList();
    }

    /** Builds every queued cache row, then removes one so that artifact reads as refreshing. */
    private void buildCacheExcept(UUID missing) {
        for (int i = 0; i < 10 && (cache.expandBatch(1000) > 0 | cache.refreshBatch(1000) > 0 | cache.reconcileMissing(1000) > 0); i++) {
            enter();
        }
        enter();
        jdbc.update("DELETE FROM ownership_effective_cache WHERE subject_id = ?", missing);
    }

    private UUID artifact(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at, attributes_json, owner_name, owner_state)
                VALUES (?, 'AWS', ?, 'AI_AGENT', 'AWS_BEDROCK_AGENT', ?, '111111111111', 'us-east-1', now(), now(), '{}'::jsonb, NULL, 'UNOWNED')""",
                id, "arn:" + id, name + "-" + id.toString().substring(0, 6));
        return id;
    }

    private UUID subjectOf(UUID artifact) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM ai_security_artifacts WHERE id = ?", UUID.class, artifact);
    }

    private void authority(String state) {
        boolean canonical = "CANONICAL".equals(state);
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, 'AI_GRID', ?, ?, CASE WHEN ? THEN now() END, 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state, accepted_by = EXCLUDED.accepted_by,
                       accepted_at = EXCLUDED.accepted_at""", tenant.getId(), state, canonical ? "test" : null, canonical));
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
