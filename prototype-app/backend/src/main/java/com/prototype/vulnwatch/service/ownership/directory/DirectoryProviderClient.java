package com.prototype.vulnwatch.service.ownership.directory;

import com.fasterxml.jackson.databind.JsonNode;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedGroup;
import com.prototype.vulnwatch.service.ownership.DirectoryService.ObservedIdentity;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * What {@link DirectoryProviderSync} needs from a directory provider (ServiceNow, Entra ID, Okta). A provider reads
 * pages of observed people, groups and memberships; the engine owns the run, the anomaly gate, the transactions, the
 * cursors and the reconciliation, and writes through {@code DirectoryService} only. Providers hold no per-run state
 * except what they keep inside the {@link Connection} they build for a run.
 */
public interface DirectoryProviderClient {

    /** The {@code identity_source.kind}: {@code SERVICENOW}, {@code ENTRA} or {@code OKTA}. */
    String kind();

    /** The provider's name in log lines, for example {@code ServiceNow}. */
    default String displayName() {
        return kind();
    }

    /** The system actor recorded for runs that were not queued by a person. */
    String actor();

    /** The tables to sync, in order. Rows may be of any kind on any table: Entra emits memberships from its group pages. */
    List<String> tables();

    /** The kinds of rows a table's pages emit. An anomaly hold on a table suspends reconciliation of exactly these kinds. */
    Set<RowKind> emits(String table);

    /**
     * Builds the run's connection from the source's decrypted credentials and scope. Called inside the tenant scope; the
     * result lives in memory for one run only.
     */
    Connection connect(UUID sourceId);

    /** Reads the page after {@code from} ({@code null} is the start). {@code complete} is true for a full scan. */
    Page fetch(Connection c, String table, ProviderCursor from, boolean complete);

    /** Called before each read pass over a table, so a provider can reset per-pass state such as an adaptive page size. */
    default void beginPass(Connection c) { }

    /** Whether {@code next} should replace the stored {@code current}. The default accepts any change; ordered cursors override. */
    default boolean advances(ProviderCursor next, ProviderCursor current) {
        return next != null && !next.equals(current);
    }

    /** The JSON value stored under the table's name in {@code identity_source.sync_cursor}. */
    default Map<String, Object> encodeCursor(ProviderCursor cursor) {
        return Map.of("token", cursor.token());
    }

    /** Reads a stored cursor entry; empty when unusable, which reads that table from the start. */
    default Optional<ProviderCursor> decodeCursor(String table, JsonNode entry) {
        String token = entry.path("token").asText(null);
        return token == null ? Optional.empty() : Optional.of(new ProviderCursor(table, token));
    }

    /** What a provider's page rows are about. */
    enum RowKind { USER, GROUP, MEMBERSHIP }

    /**
     * The decrypted credentials and scope of one run, opaque to the engine, and not a {@code java.sql.Connection}. The
     * secret never appears in {@link #toString()}.
     */
    record Connection(Object credentials, Map<String, ?> scope) {
        @Override
        public String toString() {
            return "Connection[redacted]";
        }
    }

    /** An opaque per-table position. Providers decide what the token means. */
    record ProviderCursor(String table, String token) { }

    /**
     * One page. {@code next} is the position after the page; {@code last} ends the table. {@code resetRequired} says the
     * provider's incremental state is gone (for example Graph answering 410): the engine then runs a complete scan.
     */
    record Page(List<ObservedRow> rows, ProviderCursor next, boolean last, boolean resetRequired) { }

    sealed interface ObservedRow permits ObservedUserRow, ObservedGroupRow, ObservedMembershipRow { }

    record ObservedUserRow(ObservedIdentity identity, String managerExternalId) implements ObservedRow { }

    record ObservedGroupRow(ObservedGroup group) implements ObservedRow { }

    /** A membership by external ids. Either id may be null: the row is rejected and counted. */
    record ObservedMembershipRow(String groupExternalId, String userExternalId) implements ObservedRow { }

    /** A provider failure with a code for the run's error text. Messages must never carry PII or credentials. */
    class ProviderFailure extends RuntimeException {
        private final String code;

        public ProviderFailure(String code, String message) {
            super(message, null, false, false);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }
}
