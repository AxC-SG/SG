package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.client.ServiceNowDirectoryClient;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.DirectoryImportService.ProviderRunCounts;
import com.prototype.vulnwatch.service.ownership.DirectoryImportService.ProviderRunStart;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ServiceNowSourceRequest;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** Real-PostgreSQL proof that a run promoted to a complete scan is recorded as one, so the next claim reads it that way. */
@PostgresIntegrationTest
class DirectoryProviderPromotionPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_directory_promo");
    private static final Duration SCHEDULE = Duration.ZERO;
    private static final Duration COMPLETE_EVERY = Duration.ofDays(7);
    private static final Duration STALE = Duration.ofHours(5);

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.servicenow.directory-enabled", () -> "true");
    }

    @Autowired private DirectoryImportService runs;
    @Autowired private IdentitySourceService sources;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;
    @MockitoBean private ServiceNowDirectoryClient client;
    @TestBean private OutboundHostPolicy hostPolicy;

    static OutboundHostPolicy hostPolicy() {
        return OutboundHostPolicy.forTests("servicenow=acme.service-now.com");
    }

    private UUID source;

    @BeforeEach
    void setUp() {
        String slug = "own-promo-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        Tenant tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        source = sources.create(new ServiceNowSourceRequest("Acme ServiceNow", "https://acme.service-now.com", "BASIC", "svc", "s3cret",
                null, null, null), "admin").id();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", source);
        when(client.fetchPage(any(), any(), any(), any(), anyInt())).thenThrow(new IllegalStateException("not used"));
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    private ProviderRunStart claim() {
        return runs.claimProviderRun(source, SCHEDULE, COMPLETE_EVERY, STALE, "system:test").orElseThrow();
    }

    private void finish(ProviderRunStart run, String state, List<String> anomalyTables) {
        runs.finishProviderRun(run.runId(), state, new ProviderRunCounts(0, 0, 0, 0, 0),
                Map.of("tables", Map.of(), "anomalyTables", anomalyTables), null);
    }

    @Test
    void aPromotedRunIsRecordedAsCompleteSoItsApprovalIsUsedByTheNextCompleteScan() {
        ProviderRunStart baseline = claim();
        assertThat(baseline.complete()).isTrue();
        finish(baseline, "APPLIED", List.of());

        runs.queueProviderRun(source, false, "admin");
        ProviderRunStart incremental = claim();
        assertThat(incremental.complete()).isFalse();
        runs.markProviderRunComplete(incremental.runId());
        finish(incremental, "PARTIAL", List.of("sys_user"));

        Map<String, Object> row = jdbc.queryForMap("SELECT cursor_start FROM identity_import_run WHERE id = ?", incremental.runId());
        assertThat((String) row.get("cursor_start").toString().replace(" ", "")).contains("\"complete\":true")
                .contains("\"promotedFromIncremental\":true");

        ProviderRunStart approved = claim();
        assertThat(approved.complete()).as("the approval of a promoted scan is consumed by a complete scan").isTrue();
        assertThat(approved.exemptTables()).containsExactly("sys_user");
    }

    @Test
    void anAppliedPromotedRunSatisfiesTheBaselineAndWeeklyChecks() {
        ProviderRunStart first = claim();
        // The only applied run was an incremental one promoted by a reset; make the baseline run look incremental first.
        jdbc.update("UPDATE identity_import_run SET cursor_start = '{\"complete\":false}' WHERE id = ?", first.runId());
        runs.markProviderRunComplete(first.runId());
        finish(first, "APPLIED", List.of());

        ProviderRunStart next = claim();
        assertThat(next.baseline()).as("a promoted APPLIED run counts as the complete baseline").isFalse();
        assertThat(next.complete()).isFalse();
    }
}
