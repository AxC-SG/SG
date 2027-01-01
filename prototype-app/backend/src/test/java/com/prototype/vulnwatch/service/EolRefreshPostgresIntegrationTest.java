package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.client.EolApiClient;
import com.prototype.vulnwatch.client.EolApiClient.EolCycleData;
import com.prototype.vulnwatch.client.EolApiClient.EolProductSummary;
import com.prototype.vulnwatch.client.EolApiClient.EolReleaseFetchResult;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.vulningestion.VulnerabilityQueuedRunWorkerService;
import com.prototype.vulnwatch.service.vulningestion.VulnerabilitySyncRunService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import com.prototype.vulnwatch.util.SoftwareIdentityKey;
import java.time.LocalDate;
import java.util.Arrays;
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
import org.springframework.test.context.bean.override.mockito.MockitoBean;

@PostgresIntegrationTest
class EolRefreshPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DB = LocalPostgresTestDatabase.provision("eol_refresh");

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DB);
    }

    @Autowired EolRefreshService eol;
    @Autowired IntelligenceFeedScheduleService schedules;
    @Autowired VulnerabilitySyncRunService runs;
    @Autowired VulnerabilityQueuedRunWorkerService worker;
    @Autowired TenantService tenants;
    @Autowired TenantSchemaMigrationService migrations;
    @Autowired TenantSchemaExecutionService scoped;
    @Autowired JdbcTemplate jdbc;
    @MockitoBean EolApiClient api;
    @MockitoBean com.prototype.vulnwatch.client.http.OutboundHttpClient transport;
    @MockitoBean(name = "integrationQueueExecutor") org.springframework.core.task.TaskExecutor executor;

    Tenant tenant;
    UUID asset = UUID.randomUUID();
    UUID upload = UUID.randomUUID();

    @BeforeEach
    void setup() {
        TenantContext.clear();
        jdbc.update("update platform.tenants set status='SUSPENDED'");
        for (String table : List.of("software_eol_mapping", "eol_release", "eol_product_catalog")) jdbc.update("delete from platform." + table);
        jdbc.update("delete from platform.sync_runs where run_scope='PLATFORM_VULNERABILITY'");
        jdbc.update("update platform.intelligence_feed_schedules set enabled=false");
        String slug = "eol-" + UUID.randomUUID().toString().substring(0, 8);
        tenant = tenants.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(tenant);
        tenant = tenants.resolveTenantUuid(tenant.getId());
        scoped.run(tenant, () -> {
            jdbc.update("""
                    insert into assets (id, business_criticality, created_at, identifier, name, state, type, environment)
                    values (?, 'HIGH', now(), ?, 'EOL fixture', 'ACTIVE', 'APPLICATION', 'test')
                    """, asset, asset.toString());
            jdbc.update("""
                    insert into sbom_uploads (id, asset_id, format, original_filename, status, uploaded_at)
                    values (?, ?, 'HOST_INVENTORY', 'inventory.json', 'SUCCESS', now())
                    """, upload, asset);
        });
        doAnswer(call -> { ((Runnable) call.getArgument(0)).run(); return null; }).when(executor).execute(any(Runnable.class));
        when(api.fetchAllProducts()).thenReturn(List.of(
                product("spring-boot", "pkg:maven/org.springframework.boot/spring-boot"),
                product("nodejs", "cpe:2.3:a:nodejs:node.js"), product("python", "cpe:2.3:a:python:python"),
                product("log4j", "pkg:maven/org.apache.logging.log4j/log4j-core")));
        when(api.fetchProductReleasesConditional(any(), any())).thenReturn(new EolReleaseFetchResult(false, List.of(), null));
        releases("spring-boot", null, cycle("1", false), cycle("1.5", true), cycle("2.0", true), cycle("4.2", false));
        releases("log4j", null, cycle("2", false), cycle("2.3", true), cycle("2.12", true));
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void oneFullRefreshFlagsExactPackagesAndLeavesOtherLibrariesUnknown() {
        UUID oldBoot = component("pkg:maven:org.springframework.boot:spring-boot", "1.5.14.release");
        UUID newBoot = component("pkg:maven:org.springframework.boot:spring-boot", "4.2.1");
        UUID gap = component("pkg:maven:org.springframework.boot:spring-boot", "10.1.0");
        UUID log4j = component("pkg:maven:org.apache.logging.log4j:log4j-core", "2.24.1");
        UUID oldLog4j = component("pkg:maven:org.apache.logging.log4j:log4j-core", "2.12.4");
        UUID ajv = component("pkg:npm::ajv", "6.15.0");
        UUID requests = component("pkg:pypi::requests", "2.0.1");
        UUID starter = component("pkg:maven:org.springframework.boot:spring-boot-starter-json", "2.0.5.release");

        refresh();

        assertEquals("spring-boot/1.5/true", eolOf(oldBoot));
        assertEquals("spring-boot/4.2/false", eolOf(newBoot));
        assertEquals("spring-boot/2.0/true", eolOf(starter));
        assertEquals("null/null/null", eolOf(gap));
        assertEquals("log4j/2/false", eolOf(log4j));
        assertEquals("log4j/2.12/true", eolOf(oldLog4j));
        assertEquals("null/null/null", eolOf(ajv));
        assertEquals("null/null/null", eolOf(requests));
        assertEquals(List.of("LIFECYCLE_DELTA:5"), scoped.run(tenant, () -> jdbc.queryForList(
                "select event_type||':'||count(*) from finding_delta_queue where event_type='LIFECYCLE_DELTA' group by event_type", String.class)));
    }

    @Test
    void unchangedRefreshWritesNothingAndDisappearedMatchesAreCleared() {
        UUID boot = component("pkg:maven:org.springframework.boot:spring-boot", "1.5.14.release");
        UUID log4j = component("pkg:maven:org.apache.logging.log4j:log4j-core", "2.3");
        UUID lodash = component("pkg:npm::lodash", "4.17.21");
        scoped.run(tenant, () -> jdbc.update(
                "update inventory_components set eol_slug='nodejs', eol_cycle='4', is_eol=true, eol_date='2018-04-30' where id=?", lodash));
        jdbc.update("""
                insert into platform.software_eol_mapping(software_identity_id,normalized_key,eol_slug,confirmed,created_at,updated_at)
                select id,'pkg:npm::lodash','nodejs',false,now(),now() from platform.software_identities where canonical_key='pkg:npm::lodash'
                """);
        refresh();
        assertEquals("null/null/null", eolOf(lodash));
        assertEquals("spring-boot/1.5/true", eolOf(boot));

        long revision = revision();
        refresh();
        assertEquals(revision, revision(), "an unchanged refresh must not schedule a tenant re-evaluation");

        releases("spring-boot", null, cycle("4.2", false));
        when(api.fetchAllProducts()).thenReturn(List.of(product("spring-boot", "pkg:maven/org.springframework.boot/spring-boot")));
        jdbc.update("update platform.eol_product_catalog set aliases=null where slug='log4j'");
        refresh();
        assertEquals("null/null/null", eolOf(boot), "the 1.5 cycle is no longer published");
        assertEquals("null/null/null", eolOf(log4j), "log4j no longer resolves");
    }

    @Test
    void confirmedMappingSurvivesAndMappingKeysAgreeInJavaAndSql() {
        UUID tool = component("pkg:npm::internal-tool", "2.0.5");
        jdbc.update("""
                insert into platform.software_eol_mapping(normalized_key,eol_slug,confirmed,created_at,updated_at)
                values ('pkg:npm::internal-tool','spring-boot',true,now(),now())
                """);
        jdbc.update("insert into platform.software_identities(id,canonical_key,display_name,vendor,product,created_at,updated_at) values (?,'Host-Key','x',' Google ','Chrome ',now(),now())",
                UUID.randomUUID());
        refresh();
        assertEquals("spring-boot/2.0/true", eolOf(tool));
        for (Map<String, Object> row : jdbc.queryForList("select vendor,product,canonical_key," + SoftwareIdentityKey.sql("sid")
                + " as sql_key from platform.software_identities sid")) {
            assertEquals(SoftwareIdentityKey.of((String) row.get("vendor"), (String) row.get("product"), (String) row.get("canonical_key")),
                    row.get("sql_key"));
        }
    }

    @Test
    void sqlCycleMatchingAgreesWithJava() {
        for (String version : List.of("10.4.0", "1.20.3", "1.2.3", "1.2", "v7.30.6", "1.5.14.RELEASE", "1.1.1k", "2012-r20", "source", ""))
            for (String cycle : List.of("1", "10", "1.2", "1.2.3", "7", "1.5", "1.1.1", "2012", "2012-r2", "2012-r")) {
                assertEquals(EolCycleMatch.matches(version, cycle),
                        jdbc.queryForObject("select " + EolCycleMatch.sql("v", "c") + " from (values (?::text, ?::text)) t(v,c)",
                                Boolean.class, version, cycle), version + " / " + cycle);
            }
    }

    @Test
    void releasesStoredByTheOldParserAreFetchedInFullOnceThenConditionally() {
        component("pkg:maven:org.springframework.boot:spring-boot", "1.5.14.release");
        refresh();
        jdbc.update("update platform.eol_product_catalog set last_modified='Wed, 01 Jan 2025 00:00:00 GMT' where slug='spring-boot'");
        releases("spring-boot", "Thu, 02 Jan 2025 00:00:00 GMT", cycle("1.5", true));
        clearInvocations(api);

        refresh();
        verify(api).fetchProductReleasesConditional(eq("spring-boot"), isNull());
        refresh();
        verify(api).fetchProductReleasesConditional("spring-boot", "Thu, 02 Jan 2025 00:00:00 GMT");
    }

    @Test
    void missedScheduleRunsOnceOnAWorkerAndOnlyWhenSwitchedOn() {
        jdbc.update("update platform.intelligence_feed_schedules set next_due_at=now()-interval '20 days' where sync_type='EOL_FULL_REFRESH'");
        schedules.poll();
        assertEquals(0, fullRefreshRuns(), "a schedule that is off must stay off");

        jdbc.update("update platform.intelligence_feed_schedules set enabled=true where sync_type='EOL_FULL_REFRESH'");
        new IntelligenceFeedScheduleService(jdbc, runs, BackgroundTaskExecutionPolicy.forRole("api")).poll();
        assertEquals(0, fullRefreshRuns());
        schedules.poll();
        schedules.poll();
        assertEquals(1, fullRefreshRuns());
        worker.pollQueuedRuns();
        schedules.poll();
        assertEquals(1, fullRefreshRuns());
        assertEquals("completed", jdbc.queryForObject("select status from platform.sync_runs where sync_type='EOL_FULL_REFRESH'", String.class));
    }

    private int fullRefreshRuns() {
        return jdbc.queryForObject("select count(*) from platform.sync_runs where sync_type='EOL_FULL_REFRESH'", Integer.class);
    }

    private void refresh() {
        UUID id = eol.triggerFullRefresh().runId();
        worker.pollQueuedRuns();
        var run = runs.requireRun(id);
        assertEquals("completed", run.getStatus(), run.getErrorMessage());
    }

    private UUID component(String canonicalKey, String version) {
        UUID component = UUID.randomUUID();
        jdbc.update("""
                insert into platform.software_identities (id, canonical_key, display_name, created_at, updated_at)
                values (?, ?, ?, now(), now()) on conflict (canonical_key) do nothing
                """, UUID.randomUUID(), canonicalKey, canonicalKey);
        UUID identity = jdbc.queryForObject("select id from platform.software_identities where canonical_key=?", UUID.class, canonicalKey);
        scoped.run(tenant, () -> jdbc.update("""
                insert into inventory_components (id, component_status, ecosystem, package_name, purl, version, normalized_version,
                                                  asset_id, sbom_upload_id, software_identity_id, ingested_at, last_observed_at)
                values (?, 'ACTIVE', 'test', ?, ?, ?, ?, ?, ?, ?, now(), now())
                """, component, canonicalKey, canonicalKey + "@" + version, version, version, asset, upload, identity));
        return component;
    }

    private String eolOf(UUID component) {
        return scoped.run(tenant, () -> jdbc.queryForObject(
                "select coalesce(eol_slug,'null')||'/'||coalesce(eol_cycle,'null')||'/'||coalesce(is_eol::text,'null') from inventory_components where id=?",
                String.class, component));
    }

    private long revision() {
        return jdbc.queryForObject("select required_revision from platform.tenant_intelligence_processing where tenant_id=?", Long.class, tenant.getId());
    }

    private void releases(String slug, String lastModified, EolCycleData... cycles) {
        when(api.fetchProductReleasesConditional(eq(slug), any()))
                .thenReturn(new EolReleaseFetchResult(false, Arrays.asList(cycles), lastModified));
    }

    private static EolProductSummary product(String slug, String... identifiers) {
        return new EolProductSummary(slug, slug, null, null, List.of(), List.of(identifiers));
    }

    private static EolCycleData cycle(String name, boolean ended) {
        LocalDate eolDate = ended ? LocalDate.of(2020, 1, 1) : LocalDate.now().plusYears(3);
        return new EolCycleData(name, null, eolDate, null, null, null, null, name + ".9", null, false, ended, null, null, false, null);
    }
}
