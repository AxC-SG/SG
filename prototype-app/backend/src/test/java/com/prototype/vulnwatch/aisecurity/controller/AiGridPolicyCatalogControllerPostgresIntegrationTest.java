package com.prototype.vulnwatch.aisecurity.controller;

import static com.prototype.vulnwatch.support.AuthRequest.asPlatformOwner;
import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static com.prototype.vulnwatch.support.AuthRequest.withUser;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.IngestionJobWorkerService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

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
    void aPlatformOwnerReadsTheCatalogAndItsHistory() throws Exception {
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
    }

    @Test
    void severalPoliciesArePausedAndResumedTogetherWithAReason() throws Exception {
        mockMvc.perform(change("pause", "\" Too many wrong findings \"", "AGCF-AGT-001", "AGCF-AGT-002")).andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[*].paused").value(everyItem(is(true))))
                .andExpect(jsonPath("$[*].changeReason").value(everyItem(is("Too many wrong findings"))))
                .andExpect(jsonPath("$[*].updatedBy").value(everyItem(is("test-owner"))));
        assertEquals(2, audits("ai_grid.policy.paused"));

        // Only the policy that was still running changes; the other keeps its reason and gets no second audit entry.
        mockMvc.perform(change("pause", "\"Second look\"", "AGCF-AGT-002", "AGCF-AGT-003")).andExpect(status().isOk());
        mockMvc.perform(asPlatformOwner(authedGet(BASE)))
                .andExpect(jsonPath("$[?(@.policyId=='AGCF-AGT-002')].changeReason").value("Too many wrong findings"))
                .andExpect(jsonPath("$[?(@.policyId=='AGCF-AGT-003')].changeReason").value("Second look"));
        assertEquals(3, audits("ai_grid.policy.paused"));

        mockMvc.perform(change("resume", "\"Fixed\"", "AGCF-AGT-001", "AGCF-AGT-002", "AGCF-AGT-003")).andExpect(status().isOk())
                .andExpect(jsonPath("$[*].paused").value(everyItem(is(false))));
        assertEquals(3, audits("ai_grid.policy.resumed"));
    }

    @Test
    void aBadRequestChangesNothingAndOtherRolesAreRefused() throws Exception {
        mockMvc.perform(change("pause", "\"Stop\"", "AGCF-AGT-001", "NO_SUCH_POLICY")).andExpect(status().isNotFound());
        mockMvc.perform(change("pause", "\"  \"", "AGCF-AGT-001")).andExpect(status().isBadRequest());
        mockMvc.perform(change("pause", "null", "AGCF-AGT-001")).andExpect(status().isBadRequest());
        mockMvc.perform(change("pause", "\"" + "x".repeat(501) + "\"", "AGCF-AGT-001")).andExpect(status().isBadRequest());
        mockMvc.perform(change("pause", "\"Stop\"")).andExpect(status().isBadRequest());
        mockMvc.perform(asPlatformOwner(authedGet(BASE)))
                .andExpect(jsonPath("$[?(@.policyId=='AGCF-AGT-001')].paused").value(false));

        mockMvc.perform(asPlatformOwner(authedGet(BASE + "/AGCF-AGT-001/versions/9.9.9"))).andExpect(status().isNotFound());
        mockMvc.perform(authedGet(BASE)).andExpect(status().isForbidden());
        mockMvc.perform(authedPost(BASE + "/pause").contentType(MediaType.APPLICATION_JSON)
                .content(body("\"Stop\"", "AGCF-AGT-001"))).andExpect(status().isForbidden());
    }

    private static MockHttpServletRequestBuilder change(String action, String reason, String... policyIds) {
        return withUser(asPlatformOwner(authedPost(BASE + "/" + action)), "test-owner")
                .contentType(MediaType.APPLICATION_JSON).content(body(reason, policyIds));
    }

    private static String body(String reason, String... policyIds) {
        String ids = Stream.of(policyIds).map(id -> "\"" + id + "\"").collect(Collectors.joining(","));
        return "{\"policyIds\":[" + ids + "],\"reason\":" + reason + "}";
    }

    private int audits(String action) {
        return new JdbcTemplate(new DriverManagerDataSource(DATABASE.url(), DATABASE.username(), DATABASE.password()))
                .queryForObject("select count(*) from tenant_default.audit_events where action=?", Integer.class, action);
    }
}
