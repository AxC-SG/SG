package com.prototype.vulnwatch.aisecurity.azure;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AzureRoleReachAnalyzerTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void ownerCanGiveAccessAndContributorCannot() throws Exception {
        assertTrue(access("", "BuiltInRole", "\"*\"", "").canElevate());
        var contributor = access("", "BuiltInRole", "\"*\"",
                "\"Microsoft.Authorization/*/Delete\",\"Microsoft.Authorization/*/Write\",\"Microsoft.Authorization/elevateAccess/Action\"");
        assertFalse(contributor.canElevate());
        assertFalse(contributor.broadCustomRole(), "Built-in roles are not custom roles");
        assertEquals(List.of("/subscriptions/s"), contributor.privilegedScopes());
        assertTrue(contributor.scopesComplete());
    }

    @Test
    void customWildcardsCountOnlyWhenTheyReachAPowerfulAction() throws Exception {
        assertTrue(access("", "CustomRole", "\"Microsoft.Storage/*\"", "").broadCustomRole());
        assertTrue(access("", "CustomRole", "\"*/action\"", "\"Microsoft.Authorization/*\"").broadCustomRole());
        assertFalse(access("", "CustomRole", "\"*/read\"", "").broadCustomRole());
        assertFalse(access("", "CustomRole", "\"Microsoft.Storage/storageAccounts/listKeys/action\"", "").broadCustomRole());
        assertFalse(access("", "CustomRole", "\"Microsoft.Storage/*\"",
                "\"Microsoft.Storage/storageAccounts/listKeys/action\"").broadCustomRole());
    }

    @Test
    void conditionsAndUnreadRolesAreUnknown() throws Exception {
        var conditional = access("@Resource[x]", "CustomRole", "\"*\"", "");
        assertNull(conditional.canElevate());
        assertNull(conditional.broadCustomRole());
        assertFalse(conditional.scopesComplete());
        var unread = AzureRoleReachAnalyzer.access(List.of(assignment("")), Map.of());
        assertNull(unread.canElevate());
        assertNull(unread.broadCustomRole());
        assertFalse(unread.scopesComplete());
        assertNull(AzureRoleReachAnalyzer.privileged("/x/role", Map.of()));
        var none = AzureRoleReachAnalyzer.access(List.of(), Map.of());
        assertFalse(none.canElevate());
        assertTrue(none.scopesComplete());
    }

    private AzureRoleReachAnalyzer.RoleAccess access(String condition, String type, String actions, String notActions) throws Exception {
        JsonNode role = mapper.readTree("{\"properties\":{\"type\":\"" + type + "\",\"permissions\":[{\"actions\":[" + actions
                + "],\"notActions\":[" + notActions + "]}]}}");
        return AzureRoleReachAnalyzer.access(List.of(assignment(condition)), Map.of("role", role));
    }

    private JsonNode assignment(String condition) throws Exception {
        return mapper.readTree("{\"properties\":{\"roleDefinitionId\":\"/providers/x/ROLE\",\"scope\":\"/subscriptions/S\","
                + "\"condition\":\"" + condition + "\"}}");
    }
}
