package com.prototype.vulnwatch.automation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.automation.FindingAutomationPolicy.Mode;
import com.prototype.vulnwatch.automation.FindingAutomationPolicy.Scope;
import com.prototype.vulnwatch.automation.FindingAutomationPolicy.Trigger;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.Tenant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;

/** Correlation defers new findings to the policy worker only for components an enabled creating policy covers. */
class FindingAutomationStoreTest {
    private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
    private final ObjectMapper json = new ObjectMapper();
    private final FindingAutomationStore store = new FindingAutomationStore(jdbc, json, null, null);
    private final Tenant tenant = new Tenant();
    private final UUID source = UUID.randomUUID();

    FindingAutomationStoreTest() {
        tenant.setId(UUID.randomUUID());
    }

    private InventoryComponent component(AssetType type) {
        var asset = new Asset();
        asset.setType(type);
        ReflectionTestUtils.setField(asset, "id", UUID.randomUUID());
        var component = new InventoryComponent();
        component.setAsset(asset);
        component.setPackageName("library");
        ReflectionTestUtils.setField(component, "id", UUID.randomUUID());
        return component;
    }

    private void policies(FindingAutomationPolicy... policies) throws Exception {
        var configs = new java.util.ArrayList<String>();
        for (var policy : policies) configs.add(json.writeValueAsString(policy));
        when(jdbc.queryForList(contains("from finding_automation_policies"), eq(String.class), any(Object[].class))).thenReturn(configs);
        when(jdbc.queryForList(contains("from bom_component_contributions"), eq(UUID.class), any(Object[].class))).thenReturn(List.of(source));
    }

    private static FindingAutomationPolicy policy(Mode mode, Scope scope) {
        return new FindingAutomationPolicy("policy", true, mode, List.of(), List.of(), List.of("HIGH"), 0.5,
                List.of(Trigger.MANUAL), null, List.of(scope), List.of(), List.of(), List.of(), List.of());
    }

    @Test
    void noPolicyKeepsAutomaticCreationForSbomComponents() throws Exception {
        policies();
        assertFalse(store.controlled(tenant, component(AssetType.APPLICATION)));
        assertFalse(store.controlled(tenant, component(AssetType.HOST)));
    }

    @Test
    void aCreatingPolicyControlsOnlyItsOwnScope() throws Exception {
        policies(policy(Mode.CREATE_FINDINGS, Scope.SBOM_APPLICATIONS));
        assertTrue(store.controlled(tenant, component(AssetType.APPLICATION)));
        assertFalse(store.controlled(tenant, component(AssetType.HOST)));
    }

    @Test
    void anInvestigateOnlyPolicyCreatesNothingSoItControlsNothing() throws Exception {
        policies(policy(Mode.INVESTIGATE_ONLY, Scope.SBOM_APPLICATIONS), policy(Mode.INVESTIGATE_ONLY, Scope.SOFTWARE_ASSETS));
        assertFalse(store.controlled(tenant, component(AssetType.APPLICATION)));
        assertFalse(store.controlled(tenant, component(AssetType.HOST)));
    }

    @Test
    void anApplicationComponentWithoutAnActiveSbomIsNotControlled() throws Exception {
        policies(policy(Mode.CREATE_FINDINGS, Scope.SBOM_APPLICATIONS));
        when(jdbc.queryForList(contains("from bom_component_contributions"), eq(UUID.class), any(Object[].class))).thenReturn(List.of());
        assertFalse(store.controlled(tenant, component(AssetType.APPLICATION)));
    }

    @Test
    void sourceSelectionMustIncludeOneOfTheComponentsSboms() throws Exception {
        var scoped = new FindingAutomationPolicy("policy", true, Mode.CREATE_FINDINGS, List.of(), List.of(), List.of("HIGH"), 0.5,
                List.of(Trigger.MANUAL), null, List.of(Scope.SBOM_APPLICATIONS), List.of(), List.of(), List.of(UUID.randomUUID()), List.of());
        policies(scoped);
        assertFalse(store.controlled(tenant, component(AssetType.APPLICATION)));
        when(jdbc.queryForList(anyString(), eq(String.class), any(Object[].class))).thenReturn(List.of(json.writeValueAsString(
                new FindingAutomationPolicy("policy", true, Mode.CREATE_FINDINGS, List.of(), List.of(), List.of("HIGH"), 0.5,
                        List.of(Trigger.MANUAL), null, List.of(Scope.SBOM_APPLICATIONS), List.of(), List.of(), List.of(source), List.of()))));
        assertTrue(store.controlled(tenant, component(AssetType.APPLICATION)));
    }

    @Test
    void aPolicySavedWithTheServiceNowFlagReadsAsAServiceNowTarget() throws Exception {
        var node = (com.fasterxml.jackson.databind.node.ObjectNode) json.valueToTree(policy(Mode.CREATE_FINDINGS, Scope.SOFTWARE_ASSETS));
        node.remove("ticketTarget");
        node.put("createServiceNowIncident", true);
        assertEquals(com.prototype.vulnwatch.ticketing.TicketingSystem.SERVICENOW, store.decode(node.toString()).ticketTarget());
        node.put("createServiceNowIncident", false);
        assertNull(store.decode(node.toString()).ticketTarget());
    }

    @Test
    void aTicketTargetMustBeConfiguredForTheTenant() {
        var registry = mock(com.prototype.vulnwatch.ticketing.TicketingProviderRegistry.class);
        when(registry.configuredSystems(tenant)).thenReturn(List.of(com.prototype.vulnwatch.ticketing.TicketingSystem.SERVICENOW));
        store.setTicketing(registry);
        var base = policy(Mode.CREATE_FINDINGS, Scope.SOFTWARE_ASSETS);
        java.util.function.Function<com.prototype.vulnwatch.ticketing.TicketingSystem, FindingAutomationPolicy> target = system -> new FindingAutomationPolicy(
                base.name(), true, base.mode(), base.applicationIds(), base.packageNames(), base.severities(), base.minimumConfidence(), base.triggers(),
                base.scheduleHours(), base.scopes(), base.assetIds(), base.softwareIdentityIds(), base.bomSourceIds(), base.conditions(), system);
        store.validateTicketTarget(tenant, target.apply(com.prototype.vulnwatch.ticketing.TicketingSystem.SERVICENOW));
        store.validateTicketTarget(tenant, target.apply(null));
        assertEquals("Configure Jira before choosing it for automation tickets", assertThrows(IllegalArgumentException.class,
                () -> store.validateTicketTarget(tenant, target.apply(com.prototype.vulnwatch.ticketing.TicketingSystem.JIRA))).getMessage());
    }
}
