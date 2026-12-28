package com.prototype.vulnwatch.aisecurity.controller;

import static com.prototype.vulnwatch.support.AuthRequest.asPlatformOwner;
import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.IngestionJobWorkerService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** The platform owner's catalog: which version is live, its history, and pausing it for every tenant. */
@PostgresControllerIntegrationTest
class AiGridPolicyCatalogControllerPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_grid_policy_catalog_controller");
    private static final String BASE = "/api/platform/ai-grid/policies";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private IngestionJobWorkerService ingestionJobWorkerService;
    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;
    @Autowired private MockMvc mockMvc;

    @Test
    void aPlatformOwnerReadsTheCatalogAndPausesAndResumesAPolicy() throws Exception {
        String row = "$[?(@.policyId=='AGCF-AGT-001')]";
        mockMvc.perform(asPlatformOwner(authedGet(BASE))).andExpect(status().isOk())
                .andExpect(jsonPath(row + ".version").value("2.0.0"))
                .andExpect(jsonPath(row + ".lifecycle").value("PUBLISHED"))
                .andExpect(jsonPath(row + ".catalogStatus").value("DRAFT"))
                .andExpect(jsonPath(row + ".versionCount").value(2))
                .andExpect(jsonPath(row + ".paused").value(false));
        mockMvc.perform(asPlatformOwner(authedGet(BASE + "/AGCF-AGT-001/versions"))).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].version").value("2.0.0")).andExpect(jsonPath("$[1].lifecycle").value("SUPERSEDED"));
        mockMvc.perform(asPlatformOwner(authedGet(BASE + "/AGCF-AGT-001/versions/1.0.0"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluationDefinition").isNotEmpty());

        mockMvc.perform(asPlatformOwner(authedPost(BASE + "/AGCF-AGT-001/pause"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.paused").value(true));
        mockMvc.perform(asPlatformOwner(authedPost(BASE + "/AGCF-AGT-001/resume"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.paused").value(false));
    }

    @Test
    void unknownPoliciesAreNotFoundAndOtherRolesAreRefused() throws Exception {
        mockMvc.perform(asPlatformOwner(authedPost(BASE + "/NO_SUCH_POLICY/pause"))).andExpect(status().isNotFound());
        mockMvc.perform(asPlatformOwner(authedGet(BASE + "/AGCF-AGT-001/versions/9.9.9"))).andExpect(status().isNotFound());
        mockMvc.perform(authedGet(BASE)).andExpect(status().isForbidden());
        mockMvc.perform(authedPost(BASE + "/AGCF-AGT-001/pause")).andExpect(status().isForbidden());
    }
}
