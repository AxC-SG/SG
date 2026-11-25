package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.DirectoryTable;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.FailureKind;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.ProbeOutcome;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.ServiceNowDirectoryException;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.TableProbe;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.TableSample;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.domain.ServiceNowAuthType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ConnectionTest;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.Preview;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.TablePreview;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ServiceNowSourceRequest;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient;
import java.util.Set;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.SourceView;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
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
import org.springframework.web.server.ResponseStatusException;

/** Real-PostgreSQL proof for ServiceNow identity-source configuration and lifecycle (Phase 0B contract §1.1–§1.2). */
@PostgresIntegrationTest
class OwnershipIdentitySourcePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_identity_source");
    private static final String URL = "https://acme.service-now.com";
    private static final String SECRET = "integration-s3cret";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.servicenow.directory-enabled", () -> "true");
        registry.add("app.ownership.entra.directory-enabled", () -> "true");
        // app.ownership.okta.directory-enabled stays at its default: off
    }

    /** An Entra provider that can be taken away, to prove the registry answers 409 PROVIDER_NOT_AVAILABLE rather than failing. */
    @org.springframework.boot.test.context.TestConfiguration
    static class FakeEntraProvider {
        static final java.util.concurrent.atomic.AtomicBoolean AVAILABLE = new java.util.concurrent.atomic.AtomicBoolean(true);
        static final java.util.concurrent.atomic.AtomicReference<Object> SEEN_CREDENTIALS = new java.util.concurrent.atomic.AtomicReference<>();

        @org.springframework.context.annotation.Bean
        DirectoryProviderClient fakeEntra(@org.springframework.context.annotation.Lazy IdentitySourceService sources) {
            return new DirectoryProviderClient() {
                @Override public String kind() { return AVAILABLE.get() ? "ENTRA" : "NONE"; }
                @Override public String actor() { return "entra-test"; }
                @Override public List<String> tables() { return List.of("users"); }
                @Override public Set<RowKind> emits(String table) { return Set.of(RowKind.USER); }
                @Override public Connection connect(UUID sourceId) {
                    Connection c = sources.providerConnection(sourceId);
                    SEEN_CREDENTIALS.set(c.credentials());
                    return c;
                }
                @Override public Page fetch(Connection c, String table, ProviderCursor from, boolean complete) {
                    return new Page(List.of(new ObservedUserRow(new DirectoryService.ObservedIdentity(UUID.randomUUID(), "u1",
                            "Ada Lovelace", "ada@acme.test", "ada", null, true), null)), null, true, false);
                }
            };
        }
    }

    @Autowired private IdentitySourceService sources;
    @Autowired private DirectoryService directory;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private ObjectMapper json;
    @MockitoBean private ServiceNowDirectoryClient client;
    /**
     * The real Entra provider is taken out of the registry, so the fake above is the only ENTRA provider the tests see.
     * RETURNS_MOCKS makes {@code kind()} return "" (not null) while the context starts: {@code DirectorySyncScheduler}
     * orders providers by kind in its constructor, before {@link #setUp} can stub it.
     */
    @MockitoBean(answers = org.mockito.Answers.RETURNS_MOCKS) private com.prototype.vulnwatch.service.ownership.directory.EntraDirectoryProvider realEntra;
    /** Allows the two test instances without DNS; any other host is rejected by the real policy. */
    @TestBean private OutboundHostPolicy hostPolicy;

    static OutboundHostPolicy hostPolicy() {
        return OutboundHostPolicy.forTests("servicenow=acme.service-now.com,other.service-now.com");
    }

    private Tenant tenant;

    @BeforeEach
    void setUp() {
        when(realEntra.kind()).thenReturn("NONE");
        tenant = newTenant(true);
        enter(tenant);
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void aNewSourceIsDisabledWithEncryptedWriteOnlyCredentials() throws Exception {
        SourceView created = sources.create(request(URL + "/", "basic", "svc-directory", SECRET,
                Map.of("sys_user", " active=true "), null, null), "admin");

        assertThat(created.kind()).isEqualTo("SERVICENOW");
        assertThat(created.state()).isEqualTo("DISABLED");
        assertThat(created.health()).isEqualTo("UNKNOWN");
        assertThat(created.schedule()).isEqualTo("PT24H");
        assertThat(created.instanceUrl()).isEqualTo(URL);
        assertThat(created.authType()).isEqualTo("BASIC");
        assertThat(created.hasCredentials()).isTrue();
        assertThat(created.filters()).isEqualTo(Map.of("sys_user", "active=true"));
        assertThat(json.writeValueAsString(created)).doesNotContain(SECRET).doesNotContain("svc-directory");
        assertThat(json.writeValueAsString(sources.list())).doesNotContain(SECRET);

        Map<String, Object> row = jdbc.queryForMap("SELECT credentials_enc, scope_config::text AS scope FROM identity_source WHERE id = ?",
                created.id());
        assertThat((String) row.get("credentials_enc")).startsWith("enc:t1:").doesNotContain(SECRET).doesNotContain("svc-directory");
        assertThat((String) row.get("scope")).contains("sys_user_grmember").contains("employee_number").doesNotContain(SECRET);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_events WHERE target_id = ? AND action = 'ownership.identity_source.created'",
                Long.class, created.id().toString())).isEqualTo(1L);
    }

    @Test
    void configurationFailsClosedUntilTheTenantKeyIsProvisioned() {
        enter(newTenant(false));
        assertStatus(503, () -> sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin"));
    }

    @Test
    void invalidConfigurationIsRejected() {
        assertStatus(400, () -> sources.create(request("https://evil.example.com", "BASIC", "svc", SECRET, null, null, null), "admin"));
        assertStatus(400, () -> sources.create(request("http://acme.service-now.com", "BASIC", "svc", SECRET, null, null, null), "admin"));
        assertStatus(400, () -> sources.create(request(URL + "/api/now", "BASIC", "svc", SECRET, null, null, null), "admin"));
        assertStatus(400, () -> sources.create(request(URL + "?x=1", "BASIC", "svc", SECRET, null, null, null), "admin"));
        assertStatus(400, () -> sources.create(request(URL, "BASIC", null, SECRET, null, null, null), "admin"));
        assertStatus(400, () -> sources.create(request(URL, "BASIC", "svc", " ", null, null, null), "admin"));
        assertStatus(400, () -> sources.create(request(URL, "OAUTH", "svc", SECRET, null, null, null), "admin"));
        assertStatus(400, () -> sources.create(request(URL, "BASIC", "svc", SECRET, null, "PT5M", null), "admin"));
        assertStatus(400, () -> sources.create(request(URL, "BASIC", "svc", SECRET, Map.of("sys_user", "active=true^ORDERBYname"), null, null), "admin"));
        assertStatus(400, () -> sources.create(request(URL, "BASIC", "svc", SECRET, Map.of("cmdb_ci", "active=true"), null, null), "admin"));
        assertThat(sources.list()).isEmpty();
    }

    @Test
    void changingTheInstanceNeedsTheSecretAgainAndAStaleVersionConflicts() {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin");

        assertStatus(400, () -> sources.update(created.id(),
                request("https://other.service-now.com", "BASIC", "svc", null, null, null, created.version()), "admin"));
        assertStatus(400, () -> sources.update(created.id(), request(URL, "BASIC", "svc-renamed", null, null, null, created.version()), "admin"));

        SourceView renamed = sources.update(created.id(), new ServiceNowSourceRequest("Renamed", URL, "BASIC", "svc", null, null,
                "PT6H", created.version()), "admin");
        assertThat(renamed.displayName()).isEqualTo("Renamed");
        assertThat(renamed.schedule()).isEqualTo("PT6H");
        assertThat(renamed.version()).isEqualTo(created.version() + 1);

        assertStatus(409, () -> sources.update(created.id(), request(URL, "BASIC", "svc", null, null, null, created.version()), "admin"));

        SourceView moved = sources.update(created.id(), request("https://other.service-now.com", "BEARER", null, "token-2", null, null,
                renamed.version()), "admin");
        assertThat(moved.instanceUrl()).isEqualTo("https://other.service-now.com");
        assertThat(moved.authType()).isEqualTo("BEARER");
    }

    @Test
    void aScopeChangeReturnsAnEnabledSourceToDisabledButACredentialRotationDoesNot() {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin");
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", created.id());

        SourceView rotated = sources.update(created.id(), request(URL, "BASIC", "svc", "new-secret", null, null, created.version()), "admin");
        assertThat(rotated.state()).isEqualTo("ENABLED");

        SourceView filtered = sources.update(created.id(), request(URL, "BASIC", "svc", null, Map.of("sys_user_group", "active=true"),
                null, rotated.version()), "admin");
        assertThat(filtered.state()).isEqualTo("DISABLED");
    }

    @Test
    void theConnectionTestReportsEachTableWithTheStoredCredentialsAndFilters() throws Exception {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, Map.of("sys_user", "active=true"), null, null), "admin");
        when(client.probe(argThat(c -> c != null && URL.equals(c.baseUrl()) && c.authType() == ServiceNowAuthType.BASIC
                && "svc".equals(c.username()) && SECRET.equals(c.secret())), eq(DirectoryTable.USERS), eq("active=true")))
                .thenReturn(new TableProbe(DirectoryTable.USERS, ProbeOutcome.READABLE, 1200L));
        when(client.probe(any(), eq(DirectoryTable.GROUPS), isNull()))
                .thenReturn(new TableProbe(DirectoryTable.GROUPS, ProbeOutcome.READABLE, 80L));
        when(client.probe(any(), eq(DirectoryTable.MEMBERSHIPS), isNull()))
                .thenReturn(new TableProbe(DirectoryTable.MEMBERSHIPS, ProbeOutcome.DENIED, null));

        ConnectionTest result = sources.testConnection(created.id(), "admin");

        assertThat(result.succeeded()).isFalse();
        assertThat(result.failure()).isEqualTo("PERMISSION_DENIED");
        assertThat(result.tables()).extracting(IdentitySourceService.TableCheck::outcome).containsExactly("READABLE", "READABLE", "DENIED");
        assertThat(result.tables().get(0).rowCount()).isEqualTo(1200L);
        assertThat(sources.get(created.id()).orElseThrow().state()).isEqualTo("DISABLED");
        String details = jdbc.queryForObject("SELECT details_json::text FROM audit_events WHERE target_id = ? AND action = 'ownership.identity_source.connection_tested'",
                String.class, created.id().toString());
        assertThat(details).contains("PERMISSION_DENIED").doesNotContain("1200");
    }

    @Test
    void rejectedCredentialsEndTheTestWithThatFailure() {
        SourceView created = sources.create(request(URL, "BEARER", null, "token-1", null, null, null), "admin");
        when(client.probe(any(), eq(DirectoryTable.USERS), isNull())).thenThrow(new ServiceNowDirectoryException(
                FailureKind.AUTHENTICATION_FAILED, 401, "ServiceNow rejected the integration account credentials"));

        ConnectionTest result = sources.testConnection(created.id(), "admin");

        assertThat(result.succeeded()).isFalse();
        assertThat(result.failure()).isEqualTo("AUTHENTICATION_FAILED");
        assertThat(result.tables()).isEmpty();
    }

    @Test
    void thePlatformKillSwitchBlocksTestingAndResuming() {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin");
        jdbc.update("UPDATE identity_source SET state = 'PAUSED' WHERE id = ?", created.id());
        jdbc.update("""
                INSERT INTO platform.ownership_kill_switches (id, source_kind, tenant_id, state, reason, updated_by)
                VALUES (?, 'SERVICENOW', ?, 'PAUSED', 'incident', 'operator')
                """, UUID.randomUUID(), tenant.getId());

        assertStatus(409, () -> sources.testConnection(created.id(), "admin"));
        assertStatus(409, () -> sources.preview(created.id(), "admin"));
        assertStatus(409, () -> sources.enable(created.id(), "x.y", "admin"));
        assertStatus(409, () -> sources.resume(created.id(), "admin"));
        verify(client, never()).probe(any(), any(), any());
        verify(client, never()).sample(any(), any(), any(), anyInt());
        assertThat(sources.disable(created.id(), "admin").state()).isEqualTo("DISABLED");
    }

    @Test
    void pauseResumeAndDisableFollowTheLifecycle() {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin");
        assertStatus(409, () -> sources.pause(created.id(), null, "admin"));
        assertStatus(409, () -> sources.resume(created.id(), "admin"));

        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", created.id());
        assertThat(sources.pause(created.id(), "Investigating a bad import", "admin").state()).isEqualTo("PAUSED");
        assertThat(sources.resume(created.id(), "admin").state()).isEqualTo("ENABLED");
        assertThat(sources.disable(created.id(), "admin").state()).isEqualTo("DISABLED");
        assertStatus(409, () -> sources.disable(created.id(), "admin"));
        assertStatus(400, () -> sources.pause(created.id(), "x".repeat(501), "admin"));
        assertThat(jdbc.queryForList("SELECT action FROM audit_events WHERE target_id = ? ORDER BY occurred_at", String.class,
                created.id().toString())).containsSubsequence("ownership.identity_source.paused",
                "ownership.identity_source.resumed", "ownership.identity_source.disabled");
    }

    @Test
    void aPreviewReturnsFullSampleValuesAuditsOnlyTheirNumberAndWritesNothing() throws Exception {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, Map.of("sys_user", "active=true"), null, null), "admin");
        stubReadableSamples();
        long importRuns = jdbc.queryForObject("SELECT count(*) FROM identity_import_run", Long.class);

        Preview preview = sources.preview(created.id(), "admin");

        assertThat(preview.succeeded()).isTrue();
        assertThat(preview.previewToken()).isNotBlank();
        assertThat(preview.expiresAt()).isAfter(java.time.Instant.now().plusSeconds(29 * 60));
        assertThat(preview.tables()).extracting(TablePreview::rowCount).containsExactly(1200L, 80L, 3000L);
        assertThat(preview.tables().get(0).samples()).hasSize(2);
        assertThat(preview.tables().get(0).samples().get(0)).containsEntry("email", "ada.lovelace@acme.test")
                .containsEntry("name", "Ada Lovelace");
        verify(client).sample(any(), eq(DirectoryTable.USERS), eq("active=true"), eq(IdentitySourceService.SAMPLE_ROWS));

        String details = jdbc.queryForObject("SELECT details_json::text FROM audit_events WHERE target_id = ? AND action = 'ownership.identity_source.previewed'",
                String.class, created.id().toString());
        assertThat(details).contains("\"sampleRows\": 4").doesNotContain("ada").doesNotContain("Lovelace");
        assertThat(sources.get(created.id()).orElseThrow().version()).isEqualTo(created.version());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM external_identity", Long.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM directory_user", Long.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM identity_import_run", Long.class)).isEqualTo(importRuns);
    }

    @Test
    void enablingNeedsAPreviewTokenForTheCurrentScopeFromTheSameAdminAndWorksOnce() {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin");
        stubReadableSamples();

        assertStatus(409, () -> sources.enable(created.id(), null, "admin"));
        assertStatus(409, () -> sources.enable(created.id(), "forged.token", "admin"));

        String token = sources.preview(created.id(), "admin").previewToken();
        assertStatus(409, () -> sources.enable(created.id(), token, "another-admin"));

        SourceView enabled = sources.enable(created.id(), token, "admin");
        assertThat(enabled.state()).isEqualTo("ENABLED");
        assertThat(jdbc.queryForMap("SELECT state, kind, cursor_start::jsonb ->> 'complete' AS complete FROM identity_import_run WHERE source_id = ?",
                created.id())).as("enabling queues the complete baseline scan")
                .containsEntry("state", "QUEUED").containsEntry("kind", "PROVIDER_SYNC").containsEntry("complete", "true");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_events WHERE target_id = ? AND action = 'ownership.identity_source.enabled'",
                Long.class, created.id().toString())).isEqualTo(1L);

        sources.disable(created.id(), "admin");
        assertStatus(409, () -> sources.enable(created.id(), token, "admin"));
    }

    @Test
    void anUpdateAfterThePreviewInvalidatesItsToken() {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin");
        stubReadableSamples();
        String token = sources.preview(created.id(), "admin").previewToken();

        sources.update(created.id(), request(URL, "BASIC", "svc", null, Map.of("sys_user", "active=true"), null, created.version()), "admin");

        assertStatus(409, () -> sources.enable(created.id(), token, "admin"));
        assertThat(sources.get(created.id()).orElseThrow().state()).isEqualTo("DISABLED");
    }

    @Test
    void aPreviewWithADeniedTableOrAFailureGivesNoToken() {
        SourceView created = sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin");
        when(client.sample(any(), eq(DirectoryTable.USERS), any(), anyInt()))
                .thenReturn(new TableSample(DirectoryTable.USERS, ProbeOutcome.READABLE, 1L, List.of(Map.of("sys_id", "a"))));
        when(client.sample(any(), eq(DirectoryTable.GROUPS), any(), anyInt()))
                .thenReturn(new TableSample(DirectoryTable.GROUPS, ProbeOutcome.DENIED, null, List.of()));
        when(client.sample(any(), eq(DirectoryTable.MEMBERSHIPS), any(), anyInt()))
                .thenReturn(new TableSample(DirectoryTable.MEMBERSHIPS, ProbeOutcome.READABLE, 0L, List.of()));

        Preview denied = sources.preview(created.id(), "admin");
        assertThat(denied.succeeded()).isFalse();
        assertThat(denied.failure()).isEqualTo("PERMISSION_DENIED");
        assertThat(denied.previewToken()).isNull();

        when(client.sample(any(), eq(DirectoryTable.USERS), any(), anyInt())).thenThrow(new ServiceNowDirectoryException(
                FailureKind.RATE_LIMITED, 429, "ServiceNow rate limit reached while reading sys_user"));
        Preview limited = sources.preview(created.id(), "admin");
        assertThat(limited.failure()).isEqualTo("RATE_LIMITED");
        assertThat(limited.previewToken()).isNull();
    }

    @Test
    void manualSourcesAreListedButNotConfiguredHere() {
        UUID manual = directory.manualSource("admin");

        assertThat(sources.list()).extracting(SourceView::kind).containsExactly("MANUAL");
        assertThat(sources.get(manual).orElseThrow().hasCredentials()).isFalse();
        assertStatus(409, () -> sources.update(manual, request(URL, "BASIC", "svc", SECRET, null, null, 0L), "admin"));
        assertStatus(409, () -> sources.disable(manual, "admin"));
        assertStatus(404, () -> sources.testConnection(UUID.randomUUID(), "admin"));
    }

    private static final String GUID = "11111111-2222-3333-4444-555555555555";
    private static final String ENTRA_SECRET = "entra-client-s3cret";
    private static final String OKTA_TOKEN = "okta-api-t0ken";

    private static EntraSourceRequest entra(String tenantId, String secret, List<String> groups, Long version) {
        return new EntraSourceRequest("Contoso Entra", tenantId, GUID, secret, groups, null, version);
    }

    @Test
    void entraSourceStoresEncryptedWriteOnlyCredentials() throws Exception {
        FakeEntraProvider.AVAILABLE.set(true);
        SourceView created = sources.create(entra("Contoso.com", ENTRA_SECRET, List.of(GUID), null), "admin");

        assertThat(created.kind()).isEqualTo("ENTRA");
        assertThat(created.state()).isEqualTo("DISABLED");
        assertThat(created.hasCredentials()).isTrue();
        assertThat(created.config()).containsEntry("directoryTenantId", "contoso.com").containsEntry("clientId", GUID)
                .containsEntry("groupIds", List.of(GUID));
        assertThat(json.writeValueAsString(created)).doesNotContain(ENTRA_SECRET);
        assertThat(json.writeValueAsString(sources.list())).doesNotContain(ENTRA_SECRET);

        Map<String, Object> row = jdbc.queryForMap("SELECT credentials_enc, scope_config::text AS scope FROM identity_source WHERE id = ?", created.id());
        assertThat((String) row.get("credentials_enc")).startsWith("enc:t1:").doesNotContain(ENTRA_SECRET);
        assertThat((String) row.get("scope")).doesNotContain(ENTRA_SECRET).doesNotContain("clientSecret");
        assertThat(jdbc.queryForObject("SELECT details_json::text FROM audit_events WHERE target_id = ? AND action = 'ownership.identity_source.created'",
                String.class, created.id().toString())).doesNotContain(ENTRA_SECRET).contains("ENTRA");

        enter(newTenant(false));
        assertStatus(503, () -> sources.create(entra(GUID, ENTRA_SECRET, null, null), "admin"));
    }

    @Test
    void entraUpdateKeepsTheStoredSecretUnlessThePairingChanges() {
        SourceView created = sources.create(entra(GUID, ENTRA_SECRET, null, null), "admin");
        String before = jdbc.queryForObject("SELECT credentials_enc FROM identity_source WHERE id = ?", String.class, created.id());

        SourceView renamed = sources.update(created.id(), new EntraSourceRequest("Renamed", GUID, GUID, null, null, "PT12H", created.version()), "admin");
        assertThat(renamed.displayName()).isEqualTo("Renamed");
        assertThat(jdbc.queryForObject("SELECT credentials_enc FROM identity_source WHERE id = ?", String.class, created.id())).isEqualTo(before);

        assertStatus(400, () -> sources.update(created.id(), entra("other.example.com", null, null, renamed.version()), "admin"));
        SourceView moved = sources.update(created.id(), entra("other.example.com", "new-secret", null, renamed.version()), "admin");
        assertThat(moved.config()).containsEntry("directoryTenantId", "other.example.com");
        assertThat(jdbc.queryForObject("SELECT credentials_enc FROM identity_source WHERE id = ?", String.class, created.id())).isNotEqualTo(before);
        assertStatus(409, () -> sources.update(created.id(), entra(GUID, "x", null, renamed.version()), "admin"));
        assertStatus(409, () -> sources.update(created.id(), request(URL, "BASIC", "svc", SECRET, null, null, moved.version()), "admin"));
    }

    @Test
    void entraLifecycleReachesTheRegisteredProviderWithDecryptedCredentials() {
        FakeEntraProvider.AVAILABLE.set(true);
        SourceView created = sources.create(entra(GUID, ENTRA_SECRET, null, null), "admin");

        ConnectionTest test = sources.testConnection(created.id(), "admin");
        assertThat(test.succeeded()).isTrue();
        assertThat(FakeEntraProvider.SEEN_CREDENTIALS.get()).isEqualTo(Map.of("clientSecret", ENTRA_SECRET));
        Preview preview = sources.preview(created.id(), "admin");
        assertThat(preview.succeeded()).isTrue();
        assertThat(preview.tables().get(0).samples().get(0)).containsEntry("name", "Ada Lovelace");
        SourceView enabled = sources.enable(created.id(), preview.previewToken(), "admin");
        assertThat(enabled.state()).isEqualTo("ENABLED");
        assertThat(sources.syncNow(created.id(), false, "admin").runId()).isNotNull();
        assertThat(sources.pause(created.id(), null, "admin").state()).isEqualTo("PAUSED");
        assertThat(sources.resume(created.id(), "admin").state()).isEqualTo("ENABLED");
        assertThat(jdbc.queryForObject("SELECT details_json::text FROM audit_events WHERE target_id = ? AND action = 'ownership.identity_source.connection_tested'",
                String.class, created.id().toString())).doesNotContain(ENTRA_SECRET);
    }

    @Test
    void aKindWithNoRegisteredProviderConfiguresButRefusesTestPreviewEnableAndSyncWith409() {
        FakeEntraProvider.AVAILABLE.set(false);
        try {
            SourceView created = sources.create(entra(GUID, ENTRA_SECRET, null, null), "admin");
            for (Runnable action : List.<Runnable>of(() -> sources.testConnection(created.id(), "admin"), () -> sources.preview(created.id(), "admin"),
                    () -> sources.enable(created.id(), "x.y", "admin"), () -> sources.syncNow(created.id(), false, "admin"),
                    () -> sources.resume(created.id(), "admin"))) {
                assertThatThrownBy(action::run).isInstanceOfSatisfying(SourceUnavailableException.class, ex -> {
                    assertThat(ex.getStatusCode().value()).isEqualTo(409);
                    assertThat(ex.code()).isEqualTo("PROVIDER_NOT_AVAILABLE");
                });
            }
            jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", created.id());
            assertThat(sources.disable(created.id(), "admin").state()).as("disable always works").isEqualTo("DISABLED");
        } finally {
            FakeEntraProvider.AVAILABLE.set(true);
        }
    }

    @Test
    void kindFlagOffReturns409() {
        // The Okta switch is off: even a stored Okta source cannot be tested, previewed, enabled, synced or resumed.
        UUID okta = directory.createProviderSource("OKTA", "Okta", null, "{\"orgUrl\":\"https://acme.okta.com\"}", "PT24H", "admin");
        assertStatus(409, () -> sources.create(new OktaSourceRequest("Okta", "https://acme.okta.com", null, null, OKTA_TOKEN, null, null, null), "admin"));
        assertStatus(409, () -> sources.testConnection(okta, "admin"));
        assertStatus(409, () -> sources.preview(okta, "admin"));
        assertStatus(409, () -> sources.enable(okta, "x.y", "admin"));
        assertStatus(409, () -> sources.syncNow(okta, false, "admin"));
        assertStatus(409, () -> sources.resume(okta, "admin"));
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", okta);
        assertThat(sources.disable(okta, "admin").state()).as("disable always works").isEqualTo("DISABLED");
    }

    @Test
    void killSwitchBlocksOnlyThatKind() {
        FakeEntraProvider.AVAILABLE.set(true);
        SourceView entra = sources.create(entra(GUID, ENTRA_SECRET, null, null), "admin");
        SourceView serviceNow = sources.create(request(URL, "BASIC", "svc", SECRET, null, null, null), "admin");
        jdbc.update("""
                INSERT INTO platform.ownership_kill_switches (id, source_kind, tenant_id, state, reason, updated_by)
                VALUES (?, 'ENTRA', ?, 'PAUSED', 'incident', 'operator')
                """, UUID.randomUUID(), tenant.getId());
        when(client.probe(any(), any(), any())).thenAnswer(call -> new TableProbe(call.getArgument(1), ProbeOutcome.READABLE, 1L));

        assertThatThrownBy(() -> sources.testConnection(entra.id(), "admin")).isInstanceOfSatisfying(SourceUnavailableException.class,
                ex -> assertThat(ex.code()).isEqualTo("SOURCE_KIND_PAUSED"));
        assertStatus(409, () -> sources.preview(entra.id(), "admin"));
        assertThat(sources.testConnection(serviceNow.id(), "admin").succeeded()).as("ServiceNow is unaffected").isTrue();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", entra.id());
        assertThat(sources.disable(entra.id(), "admin").state()).as("disable always works").isEqualTo("DISABLED");
    }

    private void stubReadableSamples() {
        when(client.sample(any(), eq(DirectoryTable.USERS), any(), anyInt())).thenReturn(new TableSample(DirectoryTable.USERS,
                ProbeOutcome.READABLE, 1200L, List.of(
                        Map.of("sys_id", "1".repeat(32), "name", "Ada Lovelace", "email", "ada.lovelace@acme.test"),
                        Map.of("sys_id", "2".repeat(32), "name", "Grace Hopper", "email", "grace.hopper@acme.test"))));
        when(client.sample(any(), eq(DirectoryTable.GROUPS), any(), anyInt())).thenReturn(new TableSample(DirectoryTable.GROUPS,
                ProbeOutcome.READABLE, 80L, List.of(Map.of("sys_id", "3".repeat(32), "name", "Database Team"))));
        when(client.sample(any(), eq(DirectoryTable.MEMBERSHIPS), any(), anyInt())).thenReturn(new TableSample(DirectoryTable.MEMBERSHIPS,
                ProbeOutcome.READABLE, 3000L, List.of(Map.of("sys_id", "4".repeat(32)))));
    }

    private static ServiceNowSourceRequest request(String url, String authType, String username, String secret,
                                                   Map<String, String> filters, String schedule, Long version) {
        return new ServiceNowSourceRequest("Acme ServiceNow", url, authType, username, secret, filters, schedule, version);
    }

    private static void assertStatus(int status, Runnable action) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(ResponseStatusException.class,
                ex -> assertThat(ex.getStatusCode().value()).isEqualTo(status));
    }

    private Tenant newTenant(boolean withKey) {
        String slug = "own-src-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        Tenant resolved = tenantService.resolveTenantUuid(created.getId());
        if (withKey) keys.provision(resolved.getId());
        return resolved;
    }

    private void enter(Tenant t) {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(t.getId());
        TenantContext.setCurrentSchemaName(t.getSchemaName());
    }
}
