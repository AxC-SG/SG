package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.prototype.vulnwatch.client.DirectoryClientException;
import com.prototype.vulnwatch.client.EntraDirectoryClient;
import com.prototype.vulnwatch.client.EntraDirectoryClient.GraphPage;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.ownership.DirectoryService.DirectoryUser;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ServiceNowSourceRequest;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderSync.RunResult;
import com.prototype.vulnwatch.service.ownership.directory.DirectorySyncScheduler;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.invocation.InvocationOnMock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * Real-PostgreSQL proof for the Entra directory sync: baseline load of people, groups and memberships, Review Focus 3 (a
 * 410 partway through a delta round deactivates nothing until the full resync completes), and one person across
 * ServiceNow and Entra. Graph is an in-memory fake behind the mocked client; the database is real.
 */
@PostgresIntegrationTest
class EntraDirectorySyncPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ownership_entra_sync");
    private static final String TENANT = "11111111-2222-3333-4444-555555555555";
    private static final String GRAPH = "https://graph.microsoft.com/v1.0/";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.entra.directory-enabled", () -> "true");
        registry.add("app.ownership.servicenow.directory-enabled", () -> "true");
    }

    @Autowired private DirectorySyncScheduler sync;
    @Autowired private ServiceNowDirectorySync serviceNowSync;
    @Autowired private IdentitySourceService sources;
    @Autowired private DirectoryService directory;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;
    @MockitoBean private EntraDirectoryClient client;
    @MockitoBean private ServiceNowDirectoryClient serviceNowClient;
    @TestBean private OutboundHostPolicy hostPolicy;

    static OutboundHostPolicy hostPolicy() {
        return OutboundHostPolicy.forTests("servicenow=acme.service-now.com");
    }

    private Tenant tenant;
    private UUID source;
    private FakeGraph graph;

    @BeforeEach
    void setUp() {
        String slug = "own-entra-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        source = sources.create(new EntraSourceRequest("Contoso Entra", TENANT, "22222222-2222-3333-4444-555555555555", "s3cret",
                null, null, null), "admin").id();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", source);
        graph = new FakeGraph();
        when(client.token(any())).thenReturn("tok");
        when(client.page(eq("tok"), anyString(), anyString())).thenAnswer(graph::page);
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void aBaselineRunLinksPeopleGroupsAndMembershipsAndStoresDeltaLinks() {
        graph.user("u1", "Ada Lovelace", "ada@contoso.test", true);
        graph.user("u2", "Bob Byte", "bob@contoso.test", true);
        graph.user("u3", "Carol Coder", "carol@contoso.test", false);
        graph.group("g1", "Platform", "u1", "u2");

        RunResult run = runNow();

        assertThat(run.state()).isEqualTo("APPLIED");
        assertThat(run.complete()).isTrue();
        assertThat(jdbc.queryForObject("SELECT actor FROM identity_import_run WHERE id = ?", String.class, run.runId()))
                .isEqualTo("system:entra-directory-sync");
        assertThat(identityStatus("u1")).isEqualTo("ACTIVE");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM external_identity WHERE source_id = ?", Integer.class, source))
                .as("a disabled account is evidence, not a person").isEqualTo(3);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM directory_group_member WHERE source_id = ? AND status = 'ACTIVE'", Integer.class, source)).isEqualTo(2);
        assertThat(cursor()).contains("\"users\"", "\"groups\"", "deltatoken").doesNotContain("contoso.test");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_claim", Integer.class)).as("no ownership claims").isZero();

        assertThat(sync.runSource(tenant, source, "ENTRA")).as("not due again until the schedule passes").isEmpty();
    }

    @Test
    void deltaResetMidRunDeactivatesNothingUntilResyncCompletes() {
        graph.pageSize = 1;
        graph.user("u1", "Ada Lovelace", "ada@contoso.test", true);
        graph.user("u2", "Bob Byte", "bob@contoso.test", true);
        graph.user("u3", "Carol Coder", "carol@contoso.test", true);
        graph.group("g1", "Platform", "u1", "u2", "u3");
        assertThat(runNow().state()).isEqualTo("APPLIED");

        graph.user("u1", "Ada King", "ada@contoso.test", true);
        graph.user("u2", "Bob B. Byte", "bob@contoso.test", true);
        graph.deleteUser("u3");
        graph.deleteMember("g1", "u3");
        graph.expireDeltaAfterFirstPage = true;
        List<Integer> inactiveWhileRunning = new ArrayList<>();
        graph.onRequest = url -> inactiveWhileRunning.add(jdbc.queryForObject(
                "SELECT (SELECT count(*) FROM external_identity WHERE source_id = ? AND status = 'INACTIVE')"
                        + " + (SELECT count(*) FROM directory_group_member WHERE source_id = ? AND status = 'REMOVED')"
                        + " + (SELECT count(*) FROM external_group WHERE source_id = ? AND status = 'INACTIVE')",
                Integer.class, source, source, source));
        makeDue();

        RunResult run = runNow();

        assertThat(graph.resetRequests).as("the delta round hit the 410").isGreaterThan(0);
        assertThat(run.state()).isEqualTo("APPLIED");
        assertThat(run.complete()).as("the run was promoted to a complete scan").isTrue();
        assertThat(inactiveWhileRunning).as("requests were made during the run").isNotEmpty();
        assertThat(inactiveWhileRunning).as("nothing is deactivated or removed before the resync completes").containsOnly(0);
        assertThat(identityStatus("u3")).as("after the complete resync only the absent user is inactive").isEqualTo("INACTIVE");
        assertThat(identityStatus("u1")).isEqualTo("ACTIVE");
        assertThat(identityStatus("u2")).isEqualTo("ACTIVE");
        assertThat(directory.user(person("u1")).orElseThrow().displayName()).isEqualTo("Ada King");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM directory_group_member WHERE source_id = ? AND status = 'REMOVED'", Integer.class, source))
                .isEqualTo(1);
        assertThat(cursor()).as("the next delta round starts from fresh delta links").contains("\"done\":true").contains("deltatoken");
    }

    @Test
    void aPartialDeltaRowKeepsAStoredEmailAndADisabledUserInactive() {
        graph.user("u1", "Ada Lovelace", "ada@contoso.test", true);
        graph.user("u2", "Bob Byte", "bob@contoso.test", true);
        graph.group("g1", "Platform", "u1", "u2");
        assertThat(runNow().state()).isEqualTo("APPLIED");

        graph.user("u1", "Ada Lovelace", "ada@contoso.test", false);
        makeDue();
        assertThat(runNow().complete()).isFalse();
        assertThat(identityStatus("u1")).isEqualTo("INACTIVE");
        byte[] emailIndex = jdbc.queryForObject("SELECT email_index FROM external_identity WHERE source_id = ? AND user_id = ?", byte[].class, source, person("u1"));

        // Graph reports a department change with only the changed property: no mail, no accountEnabled, no displayName.
        graph.partialUser("u1");
        graph.partialUser("u2");
        graph.partialGroup("g1");
        makeDue();
        RunResult run = runNow();

        assertThat(run.state()).isEqualTo("APPLIED");
        assertThat(run.complete()).isFalse();
        assertThat(identityStatus("u1")).as("a missing accountEnabled does not reactivate a disabled user").isEqualTo("INACTIVE");
        assertThat(identityStatus("u2")).isEqualTo("ACTIVE");
        assertThat(jdbc.queryForObject("SELECT email_index FROM external_identity WHERE source_id = ? AND user_id = ?", byte[].class, source, person("u1")))
                .as("the stored email is kept").isEqualTo(emailIndex);
        assertThat(jdbc.queryForObject("SELECT email_enc FROM external_identity WHERE source_id = ? AND user_id = ?", String.class, source, person("u1")))
                .as("the stored ciphertext of the email is kept (re-encrypted, never nulled)").isNotNull();
        assertThat(jdbc.queryForObject("SELECT email_enc FROM external_identity WHERE source_id = ? AND user_id = ?", String.class, source, person("u2")))
                .isNotNull();
        assertThat(directory.user(person("u1")).orElseThrow().displayName()).isEqualTo("Ada Lovelace");
        assertThat(jdbc.queryForObject("SELECT display_name FROM external_group WHERE source_id = ?", String.class, source)).isEqualTo("Platform");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM directory_group_member WHERE source_id = ? AND status = 'ACTIVE'", Integer.class, source)).isEqualTo(2);
    }

    @Test
    void directorySyncWithoutTenantContextFailsClosed() {
        graph.user("u1", "Ada Lovelace", "ada@contoso.test", true);
        int runsBefore = jdbc.queryForObject("SELECT count(*) FROM identity_import_run", Integer.class);

        assertThatThrownBy(() -> sync.runForTenant(null)).isInstanceOf(IllegalStateException.class).hasMessageContaining("explicit tenant context");
        assertThatThrownBy(() -> sync.runSource(null, source, "ENTRA")).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("explicit tenant context");
        // The single writer refuses too when no tenant is selected, whether the thread is unscoped or in platform mode.
        var observed = new DirectoryService.ObservedIdentity(source, "u1", "Ada Lovelace", "ada@contoso.test", null, null, true);
        TenantContext.clear();
        assertThatThrownBy(() -> directory.observeIdentity(observed, null, "system")).isInstanceOf(IllegalStateException.class);
        TenantContext.runAsPlatform(() -> assertThatThrownBy(() -> directory.observeIdentity(observed, null, "system"))
                .isInstanceOf(IllegalStateException.class));

        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM identity_import_run", Integer.class)).as("no run was recorded").isEqualTo(runsBefore);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM external_identity", Integer.class)).as("nothing was written").isZero();
        assertThat(graph.requests).as("the provider was never called").isZero();
    }

    @Test
    void aFailedResyncDeactivatesNothingAtAll() {
        graph.pageSize = 1;
        graph.user("u1", "Ada Lovelace", "ada@contoso.test", true);
        graph.user("u2", "Bob Byte", "bob@contoso.test", true);
        assertThat(runNow().state()).isEqualTo("APPLIED");

        graph.deleteUser("u2");
        graph.user("u1", "Ada King", "ada@contoso.test", true);
        graph.expireDeltaAfterFirstPage = true;
        graph.failGroupsDuringResync = true;
        makeDue();

        RunResult run = runNow();

        assertThat(run.state()).isEqualTo("FAILED");
        assertThat(identityStatus("u2")).as("a resync that errors deactivates nothing").isEqualTo("ACTIVE");
    }

    @Test
    void sameEmailFromServiceNowAndEntraLinksOnePerson() {
        UUID serviceNow = sources.create(new ServiceNowSourceRequest("Acme ServiceNow", "https://acme.service-now.com", "BASIC", "svc", "s3cret",
                null, null, null), "admin").id();
        jdbc.update("UPDATE identity_source SET state = 'ENABLED' WHERE id = ?", serviceNow);
        String sysId = String.format("%032x", 1);
        var row = new LinkedHashMap<String, String>(Map.of("sys_id", sysId, "name", "Ada Lovelace", "email", "ada@contoso.test", "user_name", "ada",
                "active", "true", "locked_out", "false", "sys_updated_on", "2026-11-01 00:00:01"));
        var cursor = new ServiceNowDirectoryClient.Cursor("2026-11-01 00:00:01", sysId);
        when(serviceNowClient.fetchPage(any(), any(), any(), any(), anyInt())).thenAnswer(invocation -> {
            boolean users = invocation.getArgument(1) == ServiceNowDirectoryClient.DirectoryTable.USERS;
            return new ServiceNowDirectoryClient.Page(users ? List.of(row) : List.of(), users ? cursor : invocation.getArgument(3), true, 500);
        });
        assertThat(serviceNowSync.runSource(tenant, serviceNow).orElseThrow().state()).isEqualTo("APPLIED");
        UUID first = directory.userIdByExternalId(serviceNow, sysId).orElseThrow();

        graph.user("entra-1", "Ada L.", "ADA@Contoso.test", true);
        assertThat(runNow().state()).isEqualTo("APPLIED");

        assertThat(person("entra-1")).as("one person with two identities").isEqualTo(first);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM directory_user", Integer.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(DISTINCT source_id) FROM external_identity WHERE user_id = ?", Integer.class, first)).isEqualTo(2);
        DirectoryUser user = directory.user(first).orElseThrow();
        assertThat(user.displayName()).as("the person created by ServiceNow keeps its name").isEqualTo("Ada Lovelace");
    }

    // ----- helpers ------------------------------------------------------------------------------------------

    private RunResult runNow() {
        Optional<RunResult> run = sync.runSource(tenant, source, "ENTRA");
        assertThat(run).as("a run was claimed").isPresent();
        return run.get();
    }

    private void makeDue() {
        jdbc.update("UPDATE identity_import_run SET created_at = created_at - interval '2 days' WHERE source_id = ?", source);
    }

    private UUID person(String externalId) {
        return directory.userIdByExternalId(source, externalId).orElseThrow();
    }

    private String identityStatus(String externalId) {
        return jdbc.queryForObject("SELECT status FROM external_identity WHERE source_id = ? AND user_id = ?", String.class, source, person(externalId));
    }

    private String cursor() {
        return jdbc.queryForObject("SELECT sync_cursor FROM identity_source WHERE id = ?", String.class, source);
    }

    /**
     * An in-memory Graph. Scan pages use {@code $skiptoken=s:N}, a delta round {@code $deltatoken=V} and its pages
     * {@code $skiptoken=dV:N}; a change bumps the version, which is what a delta link remembers.
     */
    private static final class FakeGraph {
        private static final ObjectMapper JSON = new ObjectMapper();
        final Map<String, Map<String, Object>> users = new LinkedHashMap<>();
        final Map<String, Map<String, Object>> groups = new LinkedHashMap<>();
        final Map<String, TreeSet<String>> members = new LinkedHashMap<>();
        final java.util.Set<String> partialIds = new java.util.HashSet<>();
        final Map<String, Integer> removedAt = new LinkedHashMap<>();
        final Map<String, Integer> removedMemberAt = new LinkedHashMap<>();
        int version = 1;
        int pageSize = 100;
        boolean expireDeltaAfterFirstPage;
        boolean failGroupsDuringResync;
        int resetRequests;
        int requests;
        Consumer<String> onRequest = url -> { };

        void user(String id, String name, String mail, boolean enabled) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            row.put("displayName", name);
            row.put("mail", mail);
            row.put("accountEnabled", enabled);
            row.put("version", ++version);
            users.put(id, row);
        }

        /** From now on a delta round reports this user (or group) with only the id and an unrelated property. */
        void partialUser(String id) {
            users.get(id).put("version", ++version);
            partialIds.add(id);
        }

        void partialGroup(String id) {
            groups.get(id).put("version", ++version);
            partialIds.add(id);
        }

        void deleteUser(String id) {
            users.remove(id);
            removedAt.put(id, ++version);
        }

        void group(String id, String name, String... memberIds) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            row.put("displayName", name);
            row.put("version", ++version);
            groups.put(id, row);
            members.put(id, new TreeSet<>(List.of(memberIds)));
        }

        void deleteMember(String group, String user) {
            members.get(group).remove(user);
            groups.get(group).put("version", ++version);
            removedMemberAt.put(group + "/" + user, version);
        }

        GraphPage page(InvocationOnMock invocation) {
            String url = invocation.getArgument(1);
            requests++;
            onRequest.accept(url);
            boolean usersTable = url.contains("/users/delta");
            // After the reset, the resync reads users and then fails on groups.
            if (failGroupsDuringResync && resetRequests > 0 && !usersTable) throw new DirectoryClientException("UNAVAILABLE", 503, "injected failure");
            String token = url.contains("$deltatoken=") ? url.substring(url.indexOf("$deltatoken=") + 12)
                    : url.contains("$skiptoken=") ? url.substring(url.indexOf("$skiptoken=") + 11) : null;
            int since = -1;
            int offset = 0;
            if (token == null) {
                // a scan from the start
            } else if (token.startsWith("s:")) {
                offset = Integer.parseInt(token.substring(2));
            } else if (token.startsWith("d")) {
                String[] parts = token.substring(1).split(":");
                since = Integer.parseInt(parts[0]);
                offset = Integer.parseInt(parts[1]);
                if (expireDeltaAfterFirstPage) return gone();
            } else {
                since = Integer.parseInt(token);
            }
            if (since >= 0 && expireDeltaAfterFirstPage && offset > 0) return gone();
            List<JsonNode> items = usersTable ? userItems(since) : groupItems(since);
            int end = Math.min(items.size(), offset + pageSize);
            List<JsonNode> slice = new ArrayList<>(items.subList(Math.min(offset, items.size()), end));
            String table = usersTable ? "users" : "groups";
            if (end < items.size()) {
                String next = since >= 0 ? "d" + since + ":" + end : "s:" + end;
                return new GraphPage(slice, GRAPH + table + "/delta?$skiptoken=" + next, null);
            }
            return new GraphPage(slice, null, GRAPH + table + "/delta?$deltatoken=" + version);
        }

        private GraphPage gone() {
            resetRequests++;
            throw DirectoryClientException.reset(410, "delta state expired");
        }

        private List<JsonNode> userItems(int since) {
            List<JsonNode> items = new ArrayList<>();
            users.values().stream().filter(row -> (int) row.get("version") > since).forEach(row -> {
                ObjectNode node = JSON.valueToTree(row);
                node.remove("version");
                if (since >= 0 && partialIds.contains(row.get("id"))) {
                    node = JSON.createObjectNode();
                    node.put("id", (String) row.get("id")).put("department", "Platform");
                }
                items.add(node);
            });
            if (since >= 0) removedAt.forEach((id, at) -> {
                if (at > since) items.add(JSON.createObjectNode().put("id", id).set("@removed", JSON.createObjectNode().put("reason", "deleted")));
            });
            return items;
        }

        private List<JsonNode> groupItems(int since) {
            List<JsonNode> items = new ArrayList<>();
            groups.values().stream().filter(row -> (int) row.get("version") > since).forEach(row -> {
                ObjectNode node = JSON.valueToTree(row);
                node.remove("version");
                if (since >= 0 && partialIds.contains(row.get("id"))) node.remove("displayName");
                var delta = node.putArray("members@delta");
                String id = (String) row.get("id");
                members.get(id).forEach(member -> delta.add(JSON.createObjectNode().put("@odata.type", "#microsoft.graph.user").put("id", member)));
                if (since >= 0) removedMemberAt.forEach((key, at) -> {
                    if (key.startsWith(id + "/") && at > since) {
                        delta.add(JSON.createObjectNode().put("@odata.type", "#microsoft.graph.user").put("id", key.substring(id.length() + 1))
                                .set("@removed", JSON.createObjectNode().put("reason", "deleted")));
                    }
                });
                items.add(node);
            });
            return items;
        }
    }
}
