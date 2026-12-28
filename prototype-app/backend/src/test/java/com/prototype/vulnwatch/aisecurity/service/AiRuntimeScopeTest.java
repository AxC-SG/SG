package com.prototype.vulnwatch.aisecurity.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.azure.AzureFoundryRuntimeCollectionService;
import com.prototype.vulnwatch.aisecurity.copilot.CopilotStudioRuntimeCollectionService;
import com.prototype.vulnwatch.aisecurity.controller.AiAgentExecutionController;
import com.prototype.vulnwatch.domain.Tenant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class AiRuntimeScopeTest {
    private static void gone(Runnable call) {
        var error = assertThrows(ResponseStatusException.class, call::run);
        assertEquals(HttpStatus.GONE, error.getStatusCode());
        assertEquals(AiRuntimeScope.REASON, error.getReason());
    }
    @Test void enabledProviderCollectorsNeverAccessCredentialsOrProviderApis() {
        var foundry = new AzureFoundryRuntimeCollectionService(null,null,null,null,null,null,null,true);
        var copilot = new CopilotStudioRuntimeCollectionService(null,null,null,null,null,null,true,true);
        gone(() -> foundry.run(new Tenant()));
        gone(() -> copilot.run(new Tenant(), UUID.randomUUID()));
    }
    @Test void executionReadEndpointsAreRetiredWithoutReadingHistoricalData() {
        var execution = mock(AiAgentExecutionApiService.class);
        var controller = new AiAgentExecutionController(null,null,execution);
        gone(() -> controller.list(null,null,null,null,null,null,0,50));
        gone(() -> controller.timeline(UUID.randomUUID()));
        gone(() -> controller.relationships(UUID.randomUUID()));
        verifyNoInteractions(execution);
    }
    @Test void sharedExecutionWriteBoundaryRejectsEvenDirectCalls() {
        var service = new AiAgentExecutionIngestionService(null,null,null,null,1000,16384,30,3);
        gone(() -> service.ingest(new Tenant(),null,null));
    }
    @Test void curatedActivityCannotEnterThroughTheGeneralEvidencePort() {
        var service = new AiGridHostContextService(null,new ObjectMapper());
        var input = new AiGridHostContextService.TrustedFactInput("activity.agent_invocation_observed",
                new ObjectMapper().valueToTree(true),"KNOWN",null,null,null,null,1.0);
        gone(() -> service.ingestTrusted(new Tenant(),UUID.randomUUID(),"SCOUT_AWS_ACTIVITY",input));
    }
    @Test void tenantPolicyActivationCannotOverrideTheReleaseScope() {
        var policySwitch = org.mockito.Mockito.mock(AiGridPolicySwitchService.class, org.mockito.Mockito.CALLS_REAL_METHODS);
        gone(() -> policySwitch.setEnabled(new Tenant(),"AGCF-RT-005",true,"test","test"));
    }
}
