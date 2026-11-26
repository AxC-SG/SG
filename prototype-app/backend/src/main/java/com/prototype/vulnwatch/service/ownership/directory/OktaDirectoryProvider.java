package com.prototype.vulnwatch.service.ownership.directory;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.DirectoryClientException;
import com.prototype.vulnwatch.client.OktaDirectoryClient;
import com.prototype.vulnwatch.client.OktaDirectoryClient.Credentials;
import com.prototype.vulnwatch.client.OktaDirectoryClient.OktaPage;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedGroup;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedIdentity;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Adapts {@link OktaDirectoryClient} to the shared engine: Okta users, groups and group memberships, with no ownership
 * claims. Tables are read in the order {@code users}, {@code groups}, {@code memberships}.
 *
 * <ul>
 *   <li>{@code users}: a complete scan lists every user (Okta omits deprovisioned users from a plain list, so they read as
 *       absent). An incremental round adds {@code search=lastUpdated gt "<since>"}, which also returns deprovisioned users.</li>
 *   <li>{@code groups}: the group list, always read in full.</li>
 *   <li>{@code memberships}: reads {@code /groups/{id}/users} of every group in a complete scan, and in an incremental round
 *       only of groups whose {@code lastMembershipUpdated} is after the cursor's {@code since}. Removals are never seen in an
 *       incremental round; only a complete scan removes memberships, by absence.</li>
 * </ul>
 *
 * <p>The cursor of a table is a JSON state with a {@code mode}: {@code scan} while a complete scan's pages are being read,
 * {@code delta} for an incremental round and after any round has finished. {@code since} is the start of the last finished
 * round minus a safety margin. A stored scan cursor found by an incremental run, as after a failed complete scan, is continued
 * from its stored page link; the page link is never used as a watermark.
 */
@Component
public class OktaDirectoryProvider implements DirectoryProviderClient {

    public static final String KIND = "OKTA";
    public static final String SYSTEM_ACTOR = "system:okta-directory-sync";
    static final String USERS = "users";
    static final String GROUPS = "groups";
    static final String MEMBERSHIPS = "memberships";
    static final String MODE_SCAN = "scan";
    static final String MODE_DELTA = "delta";
    /** A change made while a round was reading is picked up by the next round: it searches from this far before the round's start. */
    static final Duration SAFETY_MARGIN = Duration.ofMinutes(5);
    private static final int MAX_PAGES_PER_FETCH = 1_000;
    private static final ObjectMapper JSON = new ObjectMapper();

    /** The run's credentials, cached authorization and scope; lives in memory for one run only. */
    static final class Session {
        final UUID sourceId;
        final Credentials credentials;
        final Set<String> groupIds;
        final AtomicReference<String> authorization = new AtomicReference<>();
        final boolean oauth;

        Session(UUID sourceId, Credentials credentials, Set<String> groupIds) {
            this.sourceId = sourceId;
            this.credentials = credentials;
            this.groupIds = groupIds;
            this.oauth = credentials.apiToken() == null || credentials.apiToken().isBlank();
        }
    }

    /**
     * A table's position. {@code done} marks the end of a round. For {@code users} and {@code groups}, {@code url} is the next
     * page link of the round in progress. For {@code memberships}, {@code groupsNext} is the next page of the group list,
     * {@code queue} the groups still to read on the current page, {@code current} the group being read and {@code url} its
     * next member page; {@code groupsStarted} says the group list has been requested.
     */
    record State(String mode, boolean done, String since, String started, String url, String groupsNext, boolean groupsStarted,
                 List<String> queue, String current) {
        static State fresh(String started) {
            return new State(MODE_SCAN, false, null, started, null, null, false, List.of(), null);
        }

        State withUrl(String next) {
            return new State(mode, done, since, started, next, groupsNext, groupsStarted, queue, current);
        }

        State finished(Duration margin) {
            Instant start = Instant.parse(started);
            return new State(MODE_DELTA, true, OktaDirectoryClient.iso(start.minus(margin)), started, null, null, false, List.of(), null);
        }

        Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("mode", mode);
            out.put("done", done);
            out.put("since", since);
            out.put("started", started);
            out.put("url", url);
            out.put("groupsNext", groupsNext);
            out.put("groupsStarted", groupsStarted);
            out.put("queue", queue);
            out.put("current", current);
            return out;
        }

        String token() {
            try {
                return JSON.writeValueAsString(toMap());
            } catch (JsonProcessingException failure) {
                throw new IllegalStateException(failure);
            }
        }
    }

    private final OktaDirectoryClient client;
    private final IdentitySourceService sources;
    private final Clock clock;

    @Autowired
    public OktaDirectoryProvider(OktaDirectoryClient client, IdentitySourceService sources) {
        this(client, sources, Clock.systemUTC());
    }

    OktaDirectoryProvider(OktaDirectoryClient client, IdentitySourceService sources, Clock clock) {
        this.client = client;
        this.sources = sources;
        this.clock = clock;
    }

    @Override
    public String kind() {
        return KIND;
    }

    @Override
    public String displayName() {
        return "Okta";
    }

    @Override
    public String actor() {
        return SYSTEM_ACTOR;
    }

    @Override
    public List<String> tables() {
        return List.of(USERS, GROUPS, MEMBERSHIPS);
    }

    @Override
    public Set<RowKind> emits(String table) {
        return Set.of(switch (table) {
            case USERS -> RowKind.USER;
            case GROUPS -> RowKind.GROUP;
            case MEMBERSHIPS -> RowKind.MEMBERSHIP;
            default -> throw new IllegalArgumentException("Not an Okta directory table: " + table);
        });
    }

    @Override
    public Connection connect(UUID sourceId) {
        Connection stored = sources.providerConnection(sourceId);
        Map<?, ?> secrets = stored.credentials() instanceof Map<?, ?> map ? map : Map.of();
        Map<String, ?> scope = stored.scope();
        String orgUrl = text(scope.get("orgUrl"));
        String key = text(secrets.get("privateKeyPem"));
        String token = text(secrets.get("apiToken"));
        String clientId = text(scope.get("clientId"));
        if (orgUrl == null || (key == null && token == null) || (key != null && clientId == null)) {
            throw new ProviderFailure(DirectoryClientException.UNAUTHORIZED, "The Okta source has no usable credentials");
        }
        Set<String> groupIds = new java.util.LinkedHashSet<>();
        if (scope.get("groupIds") instanceof List<?> ids) ids.forEach(id -> groupIds.add(id.toString()));
        return new Connection(new Session(sourceId, new Credentials(orgUrl, clientId, key, token), Set.copyOf(groupIds)), scope);
    }

    @Override
    public Page fetch(Connection c, String table, ProviderCursor from, boolean complete) {
        Session session = (Session) c.credentials();
        State state = resume(session, from, complete);
        try {
            Page page = switch (table) {
                case USERS -> fetchUsers(session, state, complete);
                case GROUPS -> fetchGroups(session, state);
                case MEMBERSHIPS -> fetchMemberships(session, state, complete);
                default -> throw new IllegalArgumentException("Not an Okta directory table: " + table);
            };
            return new Page(page.rows(), new ProviderCursor(table, page.next().token()), page.last(), false);
        } catch (DirectoryClientException failure) {
            throw new ProviderFailure(failure.code(), failure.getMessage());
        }
    }

    // ----- users --------------------------------------------------------------------------------------------

    private Page fetchUsers(Session session, State state, boolean complete) {
        String org = session.credentials.orgUrl();
        // A new incremental round searches from the last round's watermark; a scan lists everyone.
        String start = OktaDirectoryClient.usersStartUrl(org, !complete && MODE_DELTA.equals(state.mode) ? state.since : null);
        List<ObservedRow> rows = new ArrayList<>();
        for (int pages = 0; pages < MAX_PAGES_PER_FETCH; pages++) {
            String url = state.url != null ? state.url : start;
            OktaPage page = read(session, url, "Okta users read");
            for (JsonNode user : page.items()) {
                ObservedIdentity identity = identity(session.sourceId, user);
                if (identity != null) rows.add(new ObservedUserRow(identity, text(user.path("profile").path("managerId"))));
            }
            state = state.withUrl(page.next());
            if (page.next() == null) return new Page(List.copyOf(rows), cursor(state.finished(SAFETY_MARGIN)), true, false);
            if (!rows.isEmpty()) return new Page(List.copyOf(rows), cursor(state), false, false);
        }
        throw tooManyEmptyPages();
    }

    /** DEPROVISIONED and SUSPENDED are inactive; every other status, locked out and password expired included, is active. */
    static ObservedIdentity identity(UUID sourceId, JsonNode user) {
        String id = text(user.path("id"));
        if (id == null) return null;
        JsonNode profile = user.path("profile");
        String name = text(profile.path("displayName"));
        if (name == null) {
            String joined = String.join(" ", java.util.stream.Stream.of(text(profile.path("firstName")), text(profile.path("lastName")))
                    .filter(Objects::nonNull).toList());
            name = joined.isBlank() ? null : joined;
        }
        String status = text(user.path("status"));
        boolean active = !("DEPROVISIONED".equalsIgnoreCase(status) || "SUSPENDED".equalsIgnoreCase(status));
        return new ObservedIdentity(sourceId, id, name, text(profile.path("email")), text(profile.path("login")),
                text(profile.path("employeeNumber")), active);
    }

    // ----- groups -------------------------------------------------------------------------------------------

    private Page fetchGroups(Session session, State state) {
        List<ObservedRow> rows = new ArrayList<>();
        for (int pages = 0; pages < MAX_PAGES_PER_FETCH; pages++) {
            String url = state.url != null ? state.url : OktaDirectoryClient.groupsStartUrl(session.credentials.orgUrl());
            OktaPage page = read(session, url, "Okta groups read");
            for (JsonNode group : page.items()) {
                String id = text(group.path("id"));
                if (id == null || !inScope(session, id)) continue;
                rows.add(new ObservedGroupRow(new ObservedGroup(session.sourceId, id, text(group.path("profile").path("name")), true)));
            }
            state = state.withUrl(page.next());
            if (page.next() == null) return new Page(List.copyOf(rows), cursor(state.finished(SAFETY_MARGIN)), true, false);
            if (!rows.isEmpty()) return new Page(List.copyOf(rows), cursor(state), false, false);
        }
        throw tooManyEmptyPages();
    }

    // ----- memberships --------------------------------------------------------------------------------------

    private Page fetchMemberships(Session session, State state, boolean complete) {
        String org = session.credentials.orgUrl();
        // A complete scan reads every group; an incremental round only the groups whose membership changed after "since".
        Instant since = complete || !MODE_DELTA.equals(state.mode) || state.since == null ? null : instant(state.since);
        List<ObservedRow> rows = new ArrayList<>();
        for (int steps = 0; steps < MAX_PAGES_PER_FETCH; steps++) {
            if (state.current != null) {
                String url = state.url != null ? state.url : OktaDirectoryClient.groupMembersStartUrl(org, state.current);
                OktaPage page;
                try {
                    page = read(session, url, "Okta group members read");
                } catch (DirectoryClientException failure) {
                    if (failure.status() == null || failure.status() != 404) throw failure;
                    state = next(state, null, null); // the group was deleted since it was listed
                    continue;
                }
                for (JsonNode member : page.items()) {
                    String userId = text(member.path("id"));
                    if (userId != null) rows.add(new ObservedMembershipRow(state.current, userId));
                }
                state = page.next() == null ? next(state, null, null) : state.withUrl(page.next());
                if (!rows.isEmpty()) return new Page(List.copyOf(rows), cursor(state), false, false);
                continue;
            }
            if (!state.queue.isEmpty()) {
                List<String> rest = state.queue.subList(1, state.queue.size());
                state = new State(state.mode, false, state.since, state.started, null, state.groupsNext, state.groupsStarted, List.copyOf(rest), state.queue.get(0));
                continue;
            }
            if (!state.groupsStarted || state.groupsNext != null) {
                String url = state.groupsStarted ? state.groupsNext : OktaDirectoryClient.groupsStartUrl(org);
                OktaPage page = read(session, url, "Okta groups read");
                List<String> queue = new ArrayList<>();
                for (JsonNode group : page.items()) {
                    String id = text(group.path("id"));
                    if (id == null || !OktaDirectoryClient.isId(id) || !inScope(session, id) || "BUILT_IN".equals(text(group.path("type")))) continue;
                    Instant changed = instant(text(group.path("lastMembershipUpdated")));
                    if (since == null || changed == null || changed.isAfter(since)) queue.add(id);
                }
                state = new State(state.mode, false, state.since, state.started, null, page.next(), true, List.copyOf(queue), null);
                continue;
            }
            return new Page(List.copyOf(rows), cursor(state.finished(SAFETY_MARGIN)), true, false);
        }
        throw tooManyEmptyPages();
    }

    private static State next(State state, String url, String current) {
        return new State(state.mode, false, state.since, state.started, url, state.groupsNext, state.groupsStarted, state.queue, current);
    }

    // ----- position -----------------------------------------------------------------------------------------

    /**
     * Where this read starts. No position reads from the start (a scan). A position the engine passes while paging, or the
     * stored position of an unfinished scan or round, continues from its stored link. A finished round starts a new
     * incremental round from its watermark, and is never the start of a complete scan. A stored link outside the org is dropped.
     */
    State resume(Session session, ProviderCursor from, boolean complete) {
        String now = OktaDirectoryClient.iso(clock.instant());
        State fresh = State.fresh(now);
        if (from == null) return fresh;
        State stored = parse(from.token());
        if (stored == null || (stored.url != null && !client.isOrgLink(session.credentials.orgHost(), stored.url))
                || (stored.groupsNext != null && !client.isOrgLink(session.credentials.orgHost(), stored.groupsNext))) {
            return fresh;
        }
        if (!stored.done) return stored;
        if (complete) return fresh;
        return new State(MODE_DELTA, false, stored.since, now, null, null, false, List.of(), null);
    }

    private OktaPage read(Session session, String url, String operation) {
        String authorization = session.authorization.get();
        boolean cached = authorization != null;
        if (!cached) {
            authorization = client.authorization(session.credentials);
            session.authorization.set(authorization);
        }
        try {
            return client.page(session.credentials, authorization, url, operation);
        } catch (DirectoryClientException failure) {
            // A token that expired mid-run is replaced once; an SSWS token is never retried.
            if (!cached || !session.oauth || !DirectoryClientException.UNAUTHORIZED.equals(failure.code())) throw failure;
            String fresh = client.authorization(session.credentials);
            session.authorization.set(fresh);
            return client.page(session.credentials, fresh, url, operation);
        }
    }

    private static boolean inScope(Session session, String groupId) {
        return session.groupIds.isEmpty() || session.groupIds.contains(groupId);
    }

    private static DirectoryClientException tooManyEmptyPages() {
        return new DirectoryClientException(DirectoryClientException.BAD_RESPONSE, null, "Okta returned too many empty pages");
    }

    // ----- cursors ------------------------------------------------------------------------------------------

    private static ProviderCursor cursor(State state) {
        return new ProviderCursor(null, state.token());
    }

    @Override
    public Map<String, Object> encodeCursor(ProviderCursor cursor) {
        State state = parse(cursor.token());
        if (state == null) throw new IllegalArgumentException("Unusable Okta cursor");
        return state.toMap();
    }

    @Override
    public Optional<ProviderCursor> decodeCursor(String table, JsonNode entry) {
        String mode = entry.path("mode").asText(null);
        if ((!MODE_SCAN.equals(mode) && !MODE_DELTA.equals(mode)) || instant(text(entry.path("started"))) == null) return Optional.empty();
        List<String> queue = new ArrayList<>();
        for (JsonNode id : entry.path("queue")) queue.add(id.asText());
        State state = new State(mode, entry.path("done").asBoolean(false), text(entry.path("since")), text(entry.path("started")),
                text(entry.path("url")), text(entry.path("groupsNext")), entry.path("groupsStarted").asBoolean(false), List.copyOf(queue),
                text(entry.path("current")));
        return Optional.of(new ProviderCursor(table, state.token()));
    }

    static State parse(String token) {
        try {
            JsonNode node = JSON.readTree(token);
            List<String> queue = new ArrayList<>();
            for (JsonNode id : node.path("queue")) queue.add(id.asText());
            String mode = node.path("mode").asText(null);
            if (!MODE_SCAN.equals(mode) && !MODE_DELTA.equals(mode)) return null;
            if (instant(text(node.path("started"))) == null) return null;
            return new State(mode, node.path("done").asBoolean(false), text(node.path("since")), text(node.path("started")),
                    text(node.path("url")), text(node.path("groupsNext")), node.path("groupsStarted").asBoolean(false), List.copyOf(queue),
                    text(node.path("current")));
        } catch (JsonProcessingException | RuntimeException unreadable) {
            return null;
        }
    }

    private static Instant instant(String value) {
        if (value == null) return null;
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException unreadable) {
            return null;
        }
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
