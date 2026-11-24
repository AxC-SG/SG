package com.prototype.vulnwatch.service.ownership.directory;

import com.fasterxml.jackson.databind.JsonNode;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.Cursor;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.DirectoryTable;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient.ServiceNowDirectoryException;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedGroup;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedIdentity;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.ServiceNowDirectorySync;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.springframework.stereotype.Component;

/**
 * Adapts {@link ServiceNowDirectoryClient} to the shared engine. Tables are read in the order users, groups,
 * memberships. The cursor token is {@code "<sys_updated_on>|<sys_id>"}, stored in {@code sync_cursor} exactly as before:
 * {@code {"sys_user":{"updatedOn":"...","sysId":"..."}}}.
 */
@Component
public class ServiceNowDirectoryProvider implements DirectoryProviderClient {

    /** The decrypted client connection plus the run's adaptive page size; lives in memory for one run. */
    private record Session(ServiceNowDirectoryClient.Connection connection, UUID sourceId, AtomicInteger pageSize) { }

    private static final String SEPARATOR = "|";

    private final ServiceNowDirectoryClient client;
    private final IdentitySourceService sources;

    public ServiceNowDirectoryProvider(ServiceNowDirectoryClient client, IdentitySourceService sources) {
        this.client = client;
        this.sources = sources;
    }

    @Override
    public String kind() {
        return IdentitySourceService.KIND;
    }

    @Override
    public String displayName() {
        return "ServiceNow";
    }

    @Override
    public String actor() {
        return ServiceNowDirectorySync.SYSTEM_ACTOR;
    }

    @Override
    public List<String> tables() {
        return Stream.of(DirectoryTable.values()).map(DirectoryTable::tableName).toList();
    }

    @Override
    public Set<RowKind> emits(String table) {
        return Set.of(switch (table(table)) {
            case USERS -> RowKind.USER;
            case GROUPS -> RowKind.GROUP;
            case MEMBERSHIPS -> RowKind.MEMBERSHIP;
        });
    }

    @Override
    public Connection connect(UUID sourceId) {
        IdentitySourceService.SyncSetup setup = sources.syncSetup(sourceId);
        return new Connection(new Session(setup.connection(), sourceId, new AtomicInteger(ServiceNowDirectoryClient.DEFAULT_PAGE_SIZE)),
                setup.filters());
    }

    @Override
    public void beginPass(Connection c) {
        session(c).pageSize.set(ServiceNowDirectoryClient.DEFAULT_PAGE_SIZE);
    }

    @Override
    public Page fetch(Connection c, String table, ProviderCursor from, boolean complete) {
        Session session = session(c);
        DirectoryTable directoryTable = table(table);
        ServiceNowDirectoryClient.Page page;
        try {
            page = client.fetchPage(session.connection, directoryTable, (String) c.scope().get(table), from == null ? null : toCursor(from),
                    session.pageSize.get());
        } catch (ServiceNowDirectoryException failure) {
            throw new ProviderFailure(failure.kind().name(), failure.getMessage());
        }
        session.pageSize.set(page.pageSize());
        List<ObservedRow> rows = page.rows().stream().map(row -> observed(session.sourceId, directoryTable, row)).toList();
        return new Page(rows, page.next() == null ? null : fromCursor(table, page.next()), page.last(), false);
    }

    @Override
    public boolean advances(ProviderCursor next, ProviderCursor current) {
        return next != null && toCursor(next).isAfter(current == null ? null : toCursor(current));
    }

    @Override
    public Map<String, Object> encodeCursor(ProviderCursor cursor) {
        Cursor value = toCursor(cursor);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("updatedOn", value.updatedOn());
        out.put("sysId", value.sysId());
        return out;
    }

    @Override
    public Optional<ProviderCursor> decodeCursor(String table, JsonNode entry) {
        return Optional.of(fromCursor(table, new Cursor(entry.path("updatedOn").asText(null), entry.path("sysId").asText(null))));
    }

    // ----- mapping --------------------------------------------------------------------------------------------

    private static ObservedRow observed(UUID sourceId, DirectoryTable table, Map<String, String> row) {
        return switch (table) {
            case USERS -> new ObservedUserRow(identity(sourceId, row), row.get("manager"));
            case GROUPS -> new ObservedGroupRow(group(sourceId, row));
            case MEMBERSHIPS -> new ObservedMembershipRow(row.get("group"), row.get("user"));
        };
    }

    /** §1.3: {@code active = false} or {@code locked_out = true} is inactive. A missing {@code active} field is not read as inactive. */
    static ObservedIdentity identity(UUID sourceId, Map<String, String> row) {
        String name = row.get("name");
        if (name == null) {
            String joined = String.join(" ", Stream.of(row.get("first_name"), row.get("last_name")).filter(Objects::nonNull).toList());
            name = joined.isBlank() ? null : joined;
        }
        boolean active = !"false".equalsIgnoreCase(row.get("active")) && !"true".equalsIgnoreCase(row.get("locked_out"));
        return new ObservedIdentity(sourceId, row.get("sys_id"), name, row.get("email"), row.get("user_name"), row.get("employee_number"), active);
    }

    static ObservedGroup group(UUID sourceId, Map<String, String> row) {
        return new ObservedGroup(sourceId, row.get("sys_id"), row.get("name"), !"false".equalsIgnoreCase(row.get("active")));
    }

    private static Session session(Connection c) {
        return (Session) c.credentials();
    }

    private static DirectoryTable table(String name) {
        return Stream.of(DirectoryTable.values()).filter(t -> t.tableName().equals(name)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Not a ServiceNow directory table: " + name));
    }

    private static Cursor toCursor(ProviderCursor cursor) {
        int split = cursor.token().indexOf(SEPARATOR);
        if (split < 0) throw new IllegalArgumentException("Unusable ServiceNow cursor");
        return new Cursor(cursor.token().substring(0, split), cursor.token().substring(split + 1));
    }

    private static ProviderCursor fromCursor(String table, Cursor cursor) {
        return new ProviderCursor(table, cursor.updatedOn() + SEPARATOR + cursor.sysId());
    }
}
