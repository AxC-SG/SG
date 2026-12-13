package com.prototype.vulnwatch.aisecurity.azure;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Says what an identity's Azure role assignments make possible. True means possible, not proven: deny assignments
 * are not read. Null means unknown, for example when a condition decides it or a role definition was not returned.
 */
final class AzureRoleReachAnalyzer {
    private static final List<String> GRANTS_ACCESS = List.of(
            "Microsoft.Authorization/roleAssignments/write", "Microsoft.Authorization/elevateAccess/action");
    private static final List<String> PRIVILEGED = List.of(
            "Microsoft.Authorization/roleAssignments/write", "Microsoft.Authorization/elevateAccess/action",
            "Microsoft.Resources/subscriptions/resourceGroups/delete");
    /** Reads keys or secrets, runs code, changes data, or changes who has access. */
    private static final List<String> HIGH_IMPACT = List.of(
            "Microsoft.Authorization/roleAssignments/write",
            "Microsoft.Storage/storageAccounts/listKeys/action",
            "Microsoft.CognitiveServices/accounts/listKeys/action",
            "Microsoft.Search/searchServices/listAdminKeys/action",
            "Microsoft.KeyVault/vaults/write",
            "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action",
            "Microsoft.Compute/virtualMachines/runCommand/action");
    private static final List<String> HIGH_IMPACT_DATA = List.of(
            "Microsoft.KeyVault/vaults/secrets/getSecret/action",
            "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
            "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete");
    /** The sanitizer rejects longer lists. */
    private static final int MAX_SCOPES = 100;

    private AzureRoleReachAnalyzer() { }

    static RoleAccess access(List<JsonNode> assignments, Map<String, JsonNode> rolesById) {
        Boolean elevate = false;
        Boolean broadCustom = false;
        List<String> scopes = new ArrayList<>();
        boolean complete = true;
        for (JsonNode assignment : assignments) {
            JsonNode properties = assignment.path("properties");
            JsonNode role = rolesById.get(roleId(properties.path("roleDefinitionId").asText()));
            if (role == null) {
                elevate = or(elevate, null);
                broadCustom = or(broadCustom, null);
                complete = false;
                continue;
            }
            boolean conditional = !properties.path("condition").asText("").isBlank();
            if (allowsAny(role, "actions", GRANTS_ACCESS)) elevate = or(elevate, conditional ? null : Boolean.TRUE);
            if (custom(role) && broad(role)) broadCustom = or(broadCustom, conditional ? null : Boolean.TRUE);
            if (privileged(role)) {
                String scope = properties.path("scope").asText("");
                // A condition can remove the risky part, so it is neither listed nor counted as safe.
                if (conditional || scope.isBlank() || scopes.size() >= MAX_SCOPES) complete = false;
                else scopes.add(scope.toLowerCase(Locale.ROOT));
            }
        }
        return new RoleAccess(elevate, broadCustom, scopes.stream().distinct().sorted().toList(), complete);
    }

    static Boolean privileged(String roleDefinitionId, Map<String, JsonNode> rolesById) {
        JsonNode role = rolesById.get(roleId(roleDefinitionId));
        return role == null ? null : Boolean.valueOf(privileged(role));
    }

    /** Built-in roles are named with and without a subscription prefix, so only the last part is compared. */
    static String roleId(String roleDefinitionId) {
        return roleDefinitionId == null ? ""
                : roleDefinitionId.substring(roleDefinitionId.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
    }

    private static boolean privileged(JsonNode role) {
        return allowsAny(role, "actions", PRIVILEGED);
    }

    private static boolean custom(JsonNode role) {
        return "CustomRole".equalsIgnoreCase(role.path("properties").path("type").asText());
    }

    private static boolean broad(JsonNode role) {
        return grantsThroughWildcard(role, "actions", "notActions", HIGH_IMPACT)
                || grantsThroughWildcard(role, "dataActions", "notDataActions", HIGH_IMPACT_DATA);
    }

    private static boolean grantsThroughWildcard(JsonNode role, String allow, String except, List<String> operations) {
        for (JsonNode permission : role.path("properties").path("permissions")) {
            for (JsonNode pattern : permission.path(allow)) {
                if (!pattern.asText().contains("*")) continue;
                for (String operation : operations) {
                    if (matches(pattern.asText(), operation) && !any(permission.path(except), operation)) return true;
                }
            }
        }
        return false;
    }

    private static boolean allowsAny(JsonNode role, String allow, List<String> operations) {
        for (JsonNode permission : role.path("properties").path("permissions")) {
            for (String operation : operations) {
                if (any(permission.path(allow), operation) && !any(permission.path("notActions"), operation)) return true;
            }
        }
        return false;
    }

    private static boolean any(JsonNode patterns, String operation) {
        for (JsonNode pattern : patterns) if (matches(pattern.asText(), operation)) return true;
        return false;
    }

    private static boolean matches(String pattern, String operation) {
        return Pattern.compile("\\Q" + pattern.replace("*", "\\E.*\\Q") + "\\E", Pattern.CASE_INSENSITIVE)
                .matcher(operation).matches();
    }

    private static Boolean or(Boolean left, Boolean right) {
        if (Boolean.TRUE.equals(left) || Boolean.TRUE.equals(right)) return true;
        return left == null || right == null ? null : Boolean.FALSE;
    }

    record RoleAccess(Boolean canElevate, Boolean broadCustomRole, List<String> privilegedScopes, boolean scopesComplete) { }
}
