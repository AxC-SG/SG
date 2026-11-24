package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.prototype.vulnwatch.client.EntraDirectoryClient;
import com.prototype.vulnwatch.client.EntraDirectoryClient.GraphPage;
import com.prototype.vulnwatch.client.OktaDirectoryClient;
import com.prototype.vulnwatch.client.OktaDirectoryClient.OktaPage;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderSync.RunResult;
import com.prototype.vulnwatch.service.ownership.directory.DirectorySyncScheduler;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.invocation.InvocationOnMock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

/**
 * Real-PostgreSQL proof for the Okta directory sync: memberships are removed only by a complete scan, and one email across
 * Entra and Okta is one person with two identities. Okta and Graph are in-memory fakes behind the HTTP clients; the
 * database is real.
 */
@PostgresIntegrationTest
class OktaDirectorySyncPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_okta_sync");
    private static final String ORG = "https://acme.okta.com";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.okta.directory-enabled", () -> "true");
        registry.add("app.ownership.entra.directory-enabled", () -> "true");
    }

    @Autowired private DirectorySyncScheduler sync;
    @Autowired private IdentitySourceService sources;
    @Autowired private DirectoryService directory;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;
    @MockitoSpyBean private OktaDirectoryClient client;
    @MockitoBean private EntraDirectoryClient entra;

    private Tenant tenant;
    private UUID source;
    private FakeOkta okta;

    @BeforeEach
    void setUp() {
        String slug = "own-okta-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        source = sources.create(new OktaSourceRequest("Acme Okta", ORG, null, null, "ssws-token", null, null, null), "admin").id();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", source);
        okta = new FakeOkta();
        doReturn("SSWS ssws-token").when(client).authorization(any());
        doAnswer(okta::page).when(client).page(any(), anyString(), anyString(), anyString());
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void aBaselineRunLinksPeopleGroupsAndMemberships() {
        okta.user("u1", "Ada Lovelace", "ada@acme.test", "ACTIVE");
        okta.user("u2", "Bob Byte", "bob@acme.test", "SUSPENDED");
        okta.group("g1", "Platform", "u1", "u2");

        RunResult run = runNow();

        assertThat(run.state()).isEqualTo("APPLIED");
        assertThat(run.complete()).isTrue();
        assertThat(jdbc.queryForObject("SELECT actor FROM identity_import_run WHERE id = ?", String.class, run.runId())).isEqualTo("system:okta-directory-sync");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM external_identity WHERE source_id = ?", Integer.class, source)).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM external_identity WHERE source_id = ? AND status = 'INACTIVE'", Integer.class, source))
                .as("a suspended user is inactive evidence").isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM directory_group_member WHERE source_id = ? AND status = 'ACTIVE'", Integer.class, source))
                .as("only the linked person is a member").isEqualTo(1);
        assertThat(cursor()).contains("\"users\"", "\"groups\"", "\"memberships\"").doesNotContain("acme.test").doesNotContain("ssws-token");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim", Integer.class)).as("no ownership claims").isZero();
    }

    @Test
    void membershipRemovalOnlyFromCompleteScan() {
        okta.user("u1", "Ada Lovelace", "ada@acme.test", "ACTIVE");
        okta.user("u2", "Bob Byte", "bob@acme.test", "ACTIVE");
        okta.group("g1", "Platform", "u1", "u2");
        assertThat(runNow().state()).isEqualTo("APPLIED");
        assertThat(membershipStatuses()).containsExactly("ACTIVE", "ACTIVE");

        okta.removeMember("g1", "u2");
        makeDue();
        RunResult incremental = runNow();

        assertThat(incremental.complete()).isFalse();
        assertThat(incremental.state()).isEqualTo("APPLIED");
        assertThat(okta.membersRequests).as("the changed group's members were read").contains("g1");
        assertThat(membershipStatuses()).as("an incremental round never removes a membership").containsExactly("ACTIVE", "ACTIVE");

        assertThat(sources.syncNow(source, true, "admin").complete()).isTrue();
        RunResult complete = runNow();

        assertThat(complete.complete()).isTrue();
        assertThat(complete.state()).isEqualTo("APPLIED");
        assertThat(membershipStatuses()).as("a complete scan removes the membership that is gone").containsExactly("ACTIVE", "REMOVED");
    }

    @Test
    void incrementalReadsMembersOfChangedGroupsOnly() {
        okta.user("u1", "Ada Lovelace", "ada@acme.test", "ACTIVE");
        okta.group("g1", "One", "u1");
        okta.group("g2", "Two", "u1");
        assertThat(runNow().state()).isEqualTo("APPLIED");
        okta.membersRequests.clear();

        okta.addMember("g2", "u1");
        makeDue();
        runNow();

        assertThat(okta.membersRequests).as("the engine reads each table in two passes").containsOnly("g2");
    }

    @Test
    void oneEmailAcrossEntraAndOktaIsOnePersonWithTwoIdentities() {
        UUID entraSource = sources.create(new EntraSourceRequest("Contoso Entra", "11111111-2222-3333-4444-555555555555",
                "22222222-2222-3333-4444-555555555555", "s3cret", null, null, null), "admin").id();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", entraSource);
        ObjectMapper json = new ObjectMapper();
        ObjectNode graphUser = json.createObjectNode().put("id", "entra-1").put("displayName", "Ada L.").put("mail", "ADA@acme.test").put("accountEnabled", true);
        when(entra.token(any())).thenReturn("tok");
        when(entra.page(eq("tok"), anyString(), anyString())).thenAnswer(invocation -> {
            String url = invocation.getArgument(1);
            List<JsonNode> items = url.contains("/users/delta") ? List.of(graphUser) : List.of();
            return new GraphPage(items, null, "https://graph.microsoft.com/v1.0/delta?$deltatoken=1");
        });
        okta.user("00u1", "Ada Lovelace", "ada@acme.test", "ACTIVE");

        assertThat(sync.runSource(tenant, entraSource, "ENTRA").orElseThrow().state()).isEqualTo("APPLIED");
        assertThat(runNow().state()).isEqualTo("APPLIED");

        UUID viaEntra = directory.userIdByExternalId(entraSource, "entra-1").orElseThrow();
        UUID viaOkta = directory.userIdByExternalId(source, "00u1").orElseThrow();
        assertThat(viaOkta).as("one person").isEqualTo(viaEntra);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM directory_user", Integer.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(DISTINCT source_id) FROM external_identity WHERE user_id = ?", Integer.class, viaOkta))
                .as("with two identities").isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM external_identity WHERE user_id = ?", Integer.class, viaOkta)).isEqualTo(2);
    }

    // ----- helpers ------------------------------------------------------------------------------------------

    private RunResult runNow() {
        Optional<RunResult> run = sync.runSource(tenant, source, "OKTA");
        assertThat(run).as("a run was claimed").isPresent();
        return run.get();
    }

    private void makeDue() {
        jdbc.update("UPDATE identity_import_run SET created_at = created_at - interval '2 days' WHERE source_id = ?", source);
    }

    private List<String> membershipStatuses() {
        return jdbc.queryForList("SELECT status FROM directory_group_member WHERE source_id = ? ORDER BY status", String.class, source);
    }

    private String cursor() {
        return jdbc.queryForObject("SELECT sync_cursor FROM identity_source WHERE id = ?", String.class, source);
    }

    /** An in-memory Okta org: Link-header paging, {@code lastMembershipUpdated} on groups and a record of which groups' members were read. */
    private static final class FakeOkta {
        private static final ObjectMapper JSON = new ObjectMapper();
        final Map<String, Map<String, Object>> users = new LinkedHashMap<>();
        final Map<String, Map<String, Object>> groups = new LinkedHashMap<>();
        final Map<String, TreeSet<String>> members = new LinkedHashMap<>();
        final List<String> membersRequests = new ArrayList<>();
        int pageSize = 100;

        void user(String id, String name, String email, String status) {
            Map<String, Object> profile = new LinkedHashMap<>();
            profile.put("login", email);
            profile.put("email", email);
            profile.put("displayName", name);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            row.put("status", status);
            row.put("profile", profile);
            users.put(id, row);
        }

        void group(String id, String name, String... memberIds) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            row.put("type", "OKTA_GROUP");
            row.put("profile", Map.of("name", name));
            row.put("lastMembershipUpdated", Instant.now().minusSeconds(86_400).toString());
            groups.put(id, row);
            members.put(id, new TreeSet<>(List.of(memberIds)));
        }

        void removeMember(String group, String user) {
            members.get(group).remove(user);
            touch(group);
        }

        void addMember(String group, String user) {
            members.get(group).add(user);
            touch(group);
        }

        private void touch(String group) {
            groups.get(group).put("lastMembershipUpdated", Instant.now().plusSeconds(60).toString());
        }

        OktaPage page(InvocationOnMock invocation) {
            String url = invocation.getArgument(2);
            URI uri = URI.create(url);
            String path = uri.getPath();
            int offset = 0;
            if (uri.getQuery() != null) {
                for (String pair : uri.getQuery().split("&")) if (pair.startsWith("after=")) offset = Integer.parseInt(pair.substring(6));
            }
            List<JsonNode> all = new ArrayList<>();
            if (path.equals("/api/v1/users")) users.values().forEach(row -> all.add(JSON.valueToTree(row)));
            else if (path.equals("/api/v1/groups")) groups.values().forEach(row -> all.add(JSON.valueToTree(row)));
            else {
                String group = path.split("/")[4];
                membersRequests.add(group);
                members.get(group).forEach(id -> all.add(JSON.createObjectNode().put("id", id)));
            }
            int end = Math.min(all.size(), offset + pageSize);
            String next = end < all.size() ? "https://acme.okta.com" + path + "?after=" + end + "&limit=200" : null;
            return new OktaPage(new ArrayList<>(all.subList(Math.min(offset, all.size()), end)), next);
        }
    }
}
