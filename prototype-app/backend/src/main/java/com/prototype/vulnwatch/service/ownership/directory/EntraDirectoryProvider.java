package com.prototype.vulnwatch.service.ownership.directory;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.DirectoryClientException;
import com.prototype.vulnwatch.client.EntraDirectoryClient;
import com.prototype.vulnwatch.client.EntraDirectoryClient.Credentials;
import com.prototype.vulnwatch.client.EntraDirectoryClient.GraphPage;
import com.prototype.vulnwatch.service.ownership.DirectoryService.GroupField;
import com.prototype.vulnwatch.service.ownership.DirectoryService.IdentityField;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedGroup;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedIdentity;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.stereotype.Component;

/**
 * Adapts {@link EntraDirectoryClient} to the shared engine: Microsoft Entra ID users, groups and group memberships, with
 * no ownership claims. Tables are {@code users} and {@code groups}; the groups table also emits memberships, read from
 * {@code members@delta}.
 *
 * <p>The stored cursor of a table is a {@link State}: the mode ({@code scan} for the page links of a complete scan,
 * {@code delta} for delta links and for the pages of a delta round), the batch being read (a scoped group list is read in
 * batches of at most 50 ids, each with its own delta chain), and one link per batch. A scan's page link is never used as a
 * delta link: an incremental run that finds a stored scan cursor, as after a failed complete scan, continues that scan
 * from its stored page link, and the scan ends by storing delta links.
 *
 * <p>A delta that reports a removal ({@code @removed}) never deactivates anything: a removed user, group or member is
 * dropped from the delta, and a removed member is counted as a rejected row. Only a complete scan, where absence is the
 * signal, deactivates, and the engine does that after the scan read every table without a page error.
 */
@Component
public class EntraDirectoryProvider implements DirectoryProviderClient {

    public static final String KIND = "ENTRA";
    public static final String SYSTEM_ACTOR = "system:entra-directory-sync";
    static final String USERS = "users";
    static final String GROUPS = "groups";
    static final String MODE_SCAN = "scan";
    static final String MODE_DELTA = "delta";
    private static final int MAX_PAGES_PER_FETCH = 1_000;
    private static final ObjectMapper JSON = new ObjectMapper();

    /** The decrypted credentials of one run and its cached token; lives in memory for one run only. */
    static final class Session {
        final UUID sourceId;
        final Credentials credentials;
        final List<String> groupIds;
        final AtomicReference<String> token = new AtomicReference<>();

        Session(UUID sourceId, Credentials credentials, List<String> groupIds) {
            this.sourceId = sourceId;
            this.credentials = credentials;
            this.groupIds = groupIds;
        }
    }

    /** A table's position. {@code urls} has one entry per batch; {@code done} marks the end of a round, whose urls are delta links. */
    record State(String mode, int batch, boolean done, String scope, List<String> urls) {
        State withUrl(int index, String url) {
            List<String> copy = new ArrayList<>(urls);
            copy.set(index, url);
            return new State(mode, batch, done, scope, copy);
        }

        State at(int index) {
            return new State(mode, index, done, scope, urls);
        }

        State finished() {
            return new State(MODE_DELTA, 0, true, scope, urls);
        }

        String token() {
            try {
                return JSON.writeValueAsString(Map.of("mode", mode, "batch", batch, "done", done, "scope", scope, "urls", urls));
            } catch (JsonProcessingException failure) {
                throw new IllegalStateException(failure);
            }
        }
    }

    private final EntraDirectoryClient client;
    private final IdentitySourceService sources;

    public EntraDirectoryProvider(EntraDirectoryClient client, IdentitySourceService sources) {
        this.client = client;
        this.sources = sources;
    }

    @Override
    public String kind() {
        return KIND;
    }

    @Override
    public String displayName() {
        return "Entra ID";
    }

    @Override
    public String actor() {
        return SYSTEM_ACTOR;
    }

    @Override
    public List<String> tables() {
        return List.of(USERS, GROUPS);
    }

    @Override
    public Set<RowKind> emits(String table) {
        return USERS.equals(table) ? Set.of(RowKind.USER) : Set.of(RowKind.GROUP, RowKind.MEMBERSHIP);
    }

    @Override
    public Connection connect(UUID sourceId) {
        Connection stored = sources.providerConnection(sourceId);
        Map<?, ?> secrets = stored.credentials() instanceof Map<?, ?> map ? map : Map.of();
        Map<String, ?> scope = stored.scope();
        String secret = secrets.get("clientSecret") == null ? null : secrets.get("clientSecret").toString();
        if (secret == null || text(scope.get("directoryTenantId")) == null || text(scope.get("clientId")) == null) {
            throw new ProviderFailure(DirectoryClientException.UNAUTHORIZED, "The Entra source has no usable credentials");
        }
        List<String> groupIds = new ArrayList<>();
        if (scope.get("groupIds") instanceof List<?> ids) ids.forEach(id -> groupIds.add(id.toString()));
        Credentials credentials = new Credentials(text(scope.get("directoryTenantId")), text(scope.get("clientId")), secret);
        return new Connection(new Session(sourceId, credentials, List.copyOf(groupIds)), scope);
    }

    @Override
    public Page fetch(Connection c, String table, ProviderCursor from, boolean complete) {
        Session session = (Session) c.credentials();
        List<String> starts = starts(table, session.groupIds);
        State state = resume(from, complete, scopeKey(table, session.groupIds), starts.size());
        List<ObservedRow> rows = new ArrayList<>();
        try {
            for (int pages = 0; pages < MAX_PAGES_PER_FETCH; pages++) {
                String url = state.urls.get(state.batch) != null ? state.urls.get(state.batch) : starts.get(state.batch);
                GraphPage page = read(session, url, "Entra ID " + table + " read");
                map(table, page, complete, session.sourceId, rows);
                if (page.nextLink() != null) {
                    if (page.nextLink().equals(url)) {
                        throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, "Entra ID repeated a paging link");
                    }
                    state = state.withUrl(state.batch, page.nextLink());
                    if (!rows.isEmpty()) return new Page(List.copyOf(rows), cursor(table, state), false, false);
                    continue;
                }
                state = state.withUrl(state.batch, page.deltaLink());
                if (state.batch + 1 >= starts.size()) {
                    return new Page(List.copyOf(rows), cursor(table, state.finished()), true, false);
                }
                state = state.at(state.batch + 1);
                if (!rows.isEmpty()) return new Page(List.copyOf(rows), cursor(table, state), false, false);
            }
            throw new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, "Entra ID returned too many empty pages");
        } catch (DirectoryClientException failure) {
            if (failure.resetRequired()) return new Page(List.of(), null, true, true);
            throw new ProviderFailure(failure.code(), failure.getMessage());
        }
    }

    // ----- paging -------------------------------------------------------------------------------------------

    /** One start URL per batch; users are one batch, a scoped group list is split into batches of at most 50 ids. */
    static List<String> starts(String table, List<String> groupIds) {
        if (USERS.equals(table)) return List.of(EntraDirectoryClient.usersStartUrl());
        if (!GROUPS.equals(table)) throw new IllegalArgumentException("Not an Entra directory table: " + table);
        if (groupIds.isEmpty()) return List.of(EntraDirectoryClient.groupsStartUrl(List.of()));
        List<String> starts = new ArrayList<>();
        int size = EntraDirectoryClient.MAX_GROUPS_PER_FILTER;
        for (int i = 0; i < groupIds.size(); i += size) {
            starts.add(EntraDirectoryClient.groupsStartUrl(groupIds.subList(i, Math.min(groupIds.size(), i + size))));
        }
        return starts;
    }

    /**
     * Where this read starts. No position reads from the start. A position the engine passes while paging continues from
     * its page link. A stored position of an incremental run is resumed: a finished round starts a new delta round from its
     * delta links, and an unfinished scan or round continues from its stored page link. A finished round is never the start
     * of a complete scan, and a position that does not fit the current scope reads from the start.
     */
    static State resume(ProviderCursor from, boolean complete, String scope, int batches) {
        State fresh = new State(MODE_SCAN, 0, false, scope, new ArrayList<>(java.util.Collections.nCopies(batches, (String) null)));
        if (from == null) return fresh;
        State stored = parse(from.token());
        if (stored == null || !scope.equals(stored.scope) || stored.urls.size() != batches || stored.batch < 0 || stored.batch >= batches) {
            return fresh;
        }
        if (!stored.done) return stored;
        return complete ? fresh : new State(MODE_DELTA, 0, false, scope, stored.urls);
    }

    private GraphPage read(Session session, String url, String operation) {
        String token = session.token.get();
        boolean cached = token != null;
        if (!cached) {
            token = client.token(session.credentials);
            session.token.set(token);
        }
        try {
            return client.page(token, url, operation);
        } catch (DirectoryClientException failure) {
            if (!cached || !DirectoryClientException.UNAUTHORIZED.equals(failure.code())) throw failure;
            // A token that expired mid-run is replaced once.
            String fresh = client.token(session.credentials);
            session.token.set(fresh);
            return client.page(fresh, url, operation);
        }
    }

    // ----- mapping ------------------------------------------------------------------------------------------

    private static void map(String table, GraphPage page, boolean complete, UUID sourceId, List<ObservedRow> rows) {
        for (JsonNode item : page.values()) {
            String id = text(item.path("id"));
            if (id == null) continue;
            boolean removed = item.has("@removed");
            if (USERS.equals(table)) {
                if (!removed) rows.add(new ObservedUserRow(identity(sourceId, item, id), null));
                else if (complete) rows.add(new ObservedUserRow(new ObservedIdentity(sourceId, id, null, null, null, null, false,
                        EnumSet.of(IdentityField.ACTIVE)), null));
            } else {
                if (removed) {
                    if (complete) rows.add(new ObservedGroupRow(new ObservedGroup(sourceId, id, null, false, EnumSet.of(GroupField.ACTIVE))));
                    continue;
                }
                String groupName = text(item.path("displayName"));
                // A delta row carries at least the changed properties: a missing name is unchanged, not a null name.
                rows.add(new ObservedGroupRow(new ObservedGroup(sourceId, id, groupName, true,
                        !item.has("displayName") ? EnumSet.of(GroupField.ACTIVE) : EnumSet.allOf(GroupField.class))));
                for (JsonNode member : item.path("members@delta")) {
                    String memberId = text(member.path("id"));
                    String type = text(member.path("@odata.type"));
                    if (memberId == null || (type != null && !"#microsoft.graph.user".equalsIgnoreCase(type))) continue;
                    if (!member.has("@removed")) rows.add(new ObservedMembershipRow(id, memberId));
                    // A removal is applied only from a complete scan, by absence. In a delta it is counted as a rejected row.
                    else if (!complete) rows.add(new ObservedMembershipRow(id, null));
                }
            }
        }
    }

    /**
     * {@code accountEnabled = false} is inactive. A delta row carries at least the changed properties, so every field the
     * row lacks is left out of {@code present}: it means unchanged, and a missing flag is neither active nor inactive.
     */
    static ObservedIdentity identity(UUID sourceId, JsonNode user, String id) {
        String name = text(user.path("displayName"));
        if (name == null) {
            String joined = String.join(" ", java.util.stream.Stream.of(text(user.path("givenName")), text(user.path("surname")))
                    .filter(Objects::nonNull).toList());
            name = joined.isBlank() ? null : joined;
        }
        boolean activeKnown = user.has("accountEnabled") && user.path("accountEnabled").isBoolean();
        boolean active = !activeKnown || user.path("accountEnabled").asBoolean();
        String mail = text(user.path("mail"));
        String upn = text(user.path("userPrincipalName"));
        String employee = text(user.path("employeeId"));
        Set<IdentityField> present = EnumSet.noneOf(IdentityField.class);
        if (name != null || user.has("displayName")) present.add(IdentityField.DISPLAY_NAME);
        if (user.has("mail")) present.add(IdentityField.EMAIL);
        if (user.has("userPrincipalName")) present.add(IdentityField.USERNAME);
        if (user.has("employeeId")) present.add(IdentityField.EMPLOYEE_NUMBER);
        if (activeKnown) present.add(IdentityField.ACTIVE);
        return new ObservedIdentity(sourceId, id, name, mail, upn, employee, active, present);
    }

    // ----- cursors ------------------------------------------------------------------------------------------

    private static ProviderCursor cursor(String table, State state) {
        return new ProviderCursor(table, state.token());
    }

    @Override
    public Map<String, Object> encodeCursor(ProviderCursor cursor) {
        State state = parse(cursor.token());
        if (state == null) throw new IllegalArgumentException("Unusable Entra cursor");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", state.mode);
        out.put("batch", state.batch);
        out.put("done", state.done);
        out.put("scope", state.scope);
        out.put("urls", state.urls);
        return out;
    }

    @Override
    public Optional<ProviderCursor> decodeCursor(String table, JsonNode entry) {
        List<String> urls = new ArrayList<>();
        for (JsonNode url : entry.path("urls")) urls.add(url.isNull() ? null : url.asText());
        String mode = entry.path("mode").asText(null);
        String scope = entry.path("scope").asText(null);
        if (!MODE_SCAN.equals(mode) && !MODE_DELTA.equals(mode) || scope == null || urls.isEmpty() || !entry.path("batch").canConvertToInt()) {
            return Optional.empty();
        }
        // A stored link that is not a Graph link is unusable: that table reads from the start.
        if (urls.stream().anyMatch(url -> url != null && !EntraDirectoryClient.isGraphLink(url))) return Optional.empty();
        State state = new State(mode, entry.path("batch").asInt(), entry.path("done").asBoolean(false), scope, java.util.Collections.unmodifiableList(urls));
        return Optional.of(cursor(table, state));
    }

    static State parse(String token) {
        try {
            JsonNode node = JSON.readTree(token);
            List<String> urls = new ArrayList<>();
            for (JsonNode url : node.path("urls")) urls.add(url.isNull() ? null : url.asText());
            return new State(node.path("mode").asText(MODE_SCAN), node.path("batch").asInt(), node.path("done").asBoolean(false),
                    node.path("scope").asText(""), java.util.Collections.unmodifiableList(urls));
        } catch (JsonProcessingException | RuntimeException unreadable) {
            return null;
        }
    }

    private static String scopeKey(String table, List<String> groupIds) {
        return GROUPS.equals(table) ? Integer.toHexString(groupIds.hashCode()) : "all";
    }

    private static String text(Object value) {
        if (value == null) return null;
        if (value instanceof JsonNode node) {
            if (node.isMissingNode() || node.isNull() || node.isContainerNode()) return null;
            String text = node.asText().trim();
            return text.isEmpty() ? null : text;
        }
        String text = value.toString().trim();
        return text.isEmpty() ? null : text;
    }
}
