package com.prototype.vulnwatch.service.ownership;

import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ConnectionTest;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.TableCheck;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.TablePreview;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedGroupRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedMembershipRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ObservedUserRow;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Page;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderFailure;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Connection test and preview for provider kinds that have no bespoke probe (Entra, Okta): read the first page of each
 * table through the provider and report it. Reads only; failure codes and messages come from {@link ProviderFailure}, which
 * must never carry PII or credentials. Any other runtime exception becomes a {@code BAD_RESPONSE} failure with a fixed message,
 * so a provider bug never surfaces as a 500 with a stack trace or leaks its message.
 */
final class ProviderProbe {

    /** A preview read: {@code failure} and {@code message} are set when it could not finish. */
    record Sampled(boolean succeeded, String failure, String message, List<TablePreview> tables) { }

    /** What any other runtime failure of a provider becomes: a clean failure result, never an unhandled 500 with a stack trace. */
    static final String UNEXPECTED_CODE = "BAD_RESPONSE";
    static final String UNEXPECTED_MESSAGE = "The provider could not be read; check the source settings and try again";

    private ProviderProbe() { }

    static ConnectionTest test(DirectoryProviderClient provider, UUID sourceId) {
        List<TableCheck> checks = new ArrayList<>();
        try {
            DirectoryProviderClient.Connection connection = provider.connect(sourceId);
            provider.beginPass(connection);
            for (String table : provider.tables()) {
                Page page = provider.fetch(connection, table, null, false);
                checks.add(new TableCheck(table, "READABLE", (long) page.rows().size()));
            }
            return new ConnectionTest(true, null, "The integration account can read every directory table", List.copyOf(checks));
        } catch (ProviderFailure failure) {
            return new ConnectionTest(false, failure.code(), failure.getMessage(), List.copyOf(checks));
        } catch (RuntimeException unexpected) {
            return new ConnectionTest(false, UNEXPECTED_CODE, UNEXPECTED_MESSAGE, List.copyOf(checks));
        }
    }

    static Sampled preview(DirectoryProviderClient provider, UUID sourceId, int sampleRows) {
        List<TablePreview> tables = new ArrayList<>();
        try {
            DirectoryProviderClient.Connection connection = provider.connect(sourceId);
            provider.beginPass(connection);
            for (String table : provider.tables()) {
                Page page = provider.fetch(connection, table, null, false);
                List<Map<String, String>> samples = page.rows().stream().limit(sampleRows).map(ProviderProbe::sample).toList();
                tables.add(new TablePreview(table, "READABLE", (long) page.rows().size(), samples));
            }
            return new Sampled(true, null, "Preview complete", List.copyOf(tables));
        } catch (ProviderFailure failure) {
            return new Sampled(false, failure.code(), failure.getMessage(), List.copyOf(tables));
        } catch (RuntimeException unexpected) {
            return new Sampled(false, UNEXPECTED_CODE, UNEXPECTED_MESSAGE, List.copyOf(tables));
        }
    }

    private static Map<String, String> sample(ObservedRow row) {
        Map<String, String> values = new LinkedHashMap<>();
        if (row instanceof ObservedUserRow user) {
            put(values, "name", user.identity().displayName());
            put(values, "email", user.identity().email());
            put(values, "username", user.identity().username());
            values.put("active", String.valueOf(user.identity().active()));
        } else if (row instanceof ObservedGroupRow group) {
            put(values, "name", group.group().displayName());
            values.put("active", String.valueOf(group.group().active()));
        } else if (row instanceof ObservedMembershipRow membership) {
            put(values, "group", membership.groupExternalId());
            put(values, "user", membership.userExternalId());
        }
        return values;
    }

    private static void put(Map<String, String> values, String key, String value) {
        if (value != null) values.put(key, value);
    }
}
