package com.prototype.vulnwatch.service.ownership.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.client.DirectoryClientException;
import com.prototype.vulnwatch.client.EntraDirectoryClient;
import com.prototype.vulnwatch.client.EntraDirectoryClient.GraphPage;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.DirectoryService;
import com.prototype.vulnwatch.service.ownership.EntraSourceRequest;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ServiceNowSourceRequest;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderSync.RunResult;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Duration;
import java.util.List;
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

/**
 * Real-PostgreSQL proof for the single directory scheduler (Task D5): one run per enabled kind per tick, a kind whose flag
 * is off is skipped, three failed runs put a source in ERROR, a run without an explicit tenant fails closed and writes
 * nothing, and the metrics a run records carry only the tenant ID, the kind and fixed outcome words.
 */
@PostgresIntegrationTest
class DirectorySyncSchedulerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_scheduler");
    private static final String DIRECTORY_TENANT = "11111111-2222-3333-4444-555555555555";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.entra.directory-enabled", () -> "true");
        registry.add("app.ownership.servicenow.directory-enabled", () -> "true");
    }

    @Autowired private DirectorySyncScheduler scheduler;
    @Autowired private DirectoryProviderSync engine;
    @Autowired private List<DirectoryProviderClient> providers;
    @Autowired private BackgroundTaskExecutionPolicy backgroundTasks;
    @Autowired private DirectorySyncMetrics metrics;
    @Autowired private MeterRegistry meters;
    @Autowired private TenantService tenantService;
    @Autowired private IdentitySourceService sources;
    @Autowired private DirectoryService directory;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;
    @MockitoBean private EntraDirectoryClient entraClient;
    @MockitoBean private ServiceNowDirectoryClient serviceNowClient;
    @TestBean private OutboundHostPolicy hostPolicy;

    static OutboundHostPolicy hostPolicy() {
        return OutboundHostPolicy.forTests("servicenow=acme.service-now.com");
    }

    private Tenant tenant;
    private UUID entra;
    private UUID serviceNow;
    private boolean entraFails;

    @BeforeEach
    void setUp() {
        String slug = "own-sched-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        entra = sources.create(new EntraSourceRequest("Contoso Entra", DIRECTORY_TENANT, "22222222-2222-3333-4444-555555555555", "s3cret",
                null, null, null), "admin").id();
        serviceNow = sources.create(new ServiceNowSourceRequest("Acme ServiceNow", "https://acme.service-now.com", "BASIC", "svc", "s3cret",
                null, null, null), "admin").id();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id IN (?, ?)", entra, serviceNow);
        entraFails = false;
        when(entraClient.token(any())).thenReturn("tok");
        when(entraClient.page(eq("tok"), anyString(), anyString())).thenAnswer(invocation -> {
            if (entraFails) throw new DirectoryClientException(DirectoryClientException.UNAVAILABLE, 503, "injected failure");
            String url = invocation.getArgument(1);
            return new GraphPage(List.of(), null, "https://graph.microsoft.com/v1.0/" + (url.contains("/users/") ? "users" : "groups")
                    + "/delta?$deltatoken=1");
        });
        when(serviceNowClient.fetchPage(any(), any(), any(), any(), anyInt())).thenAnswer(invocation ->
                new ServiceNowDirectoryClient.Page(List.of(), invocation.getArgument(3), true, 500));
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void schedulerRunsEachEnabledKindOnce() {
        List<RunResult> first = scheduler.runForTenant(tenant);

        assertThat(first).as("one run for the Entra source and one for the ServiceNow source").hasSize(2);
        assertThat(first).extracting(RunResult::state).containsOnly("APPLIED");
        assertThat(importRuns(entra)).isEqualTo(1);
        assertThat(importRuns(serviceNow)).isEqualTo(1);
        assertThat(scheduler.runForTenant(tenant)).as("neither source is due again until its schedule passes").isEmpty();
        assertThat(importRuns(entra)).isEqualTo(1);
    }

    @Test
    void flagOffSkipsKind() {
        DirectorySyncScheduler entraOff = new DirectorySyncScheduler(tenantService, engine, providers, backgroundTasks, metrics,
                true, false, false, Duration.ofHours(4), Duration.ofHours(4));

        List<RunResult> results = entraOff.runForTenant(tenant);

        assertThat(results).hasSize(1);
        assertThat(importRuns(serviceNow)).isEqualTo(1);
        assertThat(importRuns(entra)).as("a kind whose flag is off never starts a run").isZero();
        assertThat(entraOff.runSource(tenant, entra, "ENTRA")).as("nor does a per-source run of it").isEmpty();
        assertThat(importRuns(entra)).isZero();

        assertThat(scheduler.runForTenant(tenant)).as("with the flag on the queued run executes").hasSize(1);
        assertThat(importRuns(entra)).isEqualTo(1);
    }

    @Test
    void threeFailuresSetErrorState() {
        entraFails = true;
        for (int attempt = 1; attempt <= 3; attempt++) {
            jdbc.update("UPDATE identity_import_run SET created_at = created_at - interval '2 days' WHERE source_id = ?", entra);
            assertThat(scheduler.runSource(tenant, entra, "ENTRA").orElseThrow().state()).isEqualTo("FAILED");
            String state = jdbc.queryForObject("SELECT state FROM identity_source WHERE id = ?", String.class, entra);
            assertThat(state).isEqualTo(attempt < 3 ? "ENABLED" : "ERROR");
        }
        assertThat(jdbc.queryForMap("SELECT state, health FROM identity_source WHERE id = ?", entra))
                .containsEntry("state", "ERROR").containsEntry("health", "FAILING");
        assertThat(scheduler.runSource(tenant, entra, "ENTRA")).as("an ERROR source is not run again").isEmpty();
        assertThat(meters.find("ownership.directory.sync.runs").tag("tenant", tenant.getId().toString()).tag("kind", "ENTRA")
                .tag("outcome", "FAILED").counter().count()).isEqualTo(3.0);
    }

    @Test
    void schedulerWithoutTenantContextFailsClosed() {
        int runsBefore = jdbc.queryForObject("SELECT count(*) FROM identity_import_run", Integer.class);

        assertThatThrownBy(() -> scheduler.runSource(null, entra, "ENTRA")).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("explicit tenant context");
        assertThatThrownBy(() -> scheduler.runForTenant(null)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("explicit tenant context");
        // The writer refuses too when the thread has no tenant, whether unscoped or in platform mode.
        var observed = new DirectoryService.ObservedIdentity(entra, "u1", "Ada Lovelace", "ada@contoso.test", null, null, true);
        TenantContext.clear();
        assertThatThrownBy(() -> directory.observeIdentity(observed, null, "system")).isInstanceOf(IllegalStateException.class);
        TenantContext.runAsPlatform(() -> assertThatThrownBy(() -> directory.observeIdentity(observed, null, "system"))
                .isInstanceOf(IllegalStateException.class));

        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM identity_import_run", Integer.class)).as("no run was recorded").isEqualTo(runsBefore);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM external_identity", Integer.class)).as("nothing was written").isZero();
    }

    @Test
    void runMetricsCarryOnlyTheTenantAndTheKind() {
        scheduler.runForTenant(tenant);

        var runs = meters.find("ownership.directory.sync.runs").tag("tenant", tenant.getId().toString()).counters();
        assertThat(runs).extracting(counter -> counter.getId().getTag("kind")).containsExactlyInAnyOrder("ENTRA", "SERVICENOW");
        assertThat(meters.find("ownership.directory.sync.cursor.age.seconds").tag("tenant", tenant.getId().toString()).gauges())
                .as("the tick records the cursor age of each enabled kind").hasSize(2);
        assertThat(meters.find("ownership.directory.sync.cursor.age.over.slo.seconds").tag("tenant", tenant.getId().toString())
                .tag("kind", "ENTRA").gauge().value()).as("a source that just succeeded is within its SLO").isZero();
        meters.getMeters().stream().filter(meter -> meter.getId().getName().startsWith("ownership.directory.sync."))
                .forEach(meter -> assertThat(meter.getId().getTags()).allSatisfy(tag -> assertThat(DirectorySyncMetrics.TAG_KEYS).contains(tag.getKey())));
    }

    private int importRuns(UUID source) {
        return jdbc.queryForObject("SELECT count(*) FROM identity_import_run WHERE source_id = ?", Integer.class, source);
    }
}
