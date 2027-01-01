package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.asPlatformOwner;
import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static com.prototype.vulnwatch.support.AuthRequest.authedPut;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.cbom.CbomAssessmentService;
import com.prototype.vulnwatch.service.cbom.CbomPolicyRefreshService;
import com.prototype.vulnwatch.service.cbom.CbomPolicyRefreshService.Outcome;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * One rule package for every tenant against real PostgreSQL: the live version and its release notes are visible, a tenant
 * already on it gets no work, and a tenant whose CBOMs were checked with an older one is moved within the job limit.
 */
@PostgresControllerIntegrationTest
class CbomRuleLifecyclePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("cbom_rule_lifecycle");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private CbomPolicyRefreshService refresh;
    @Autowired private CbomAssessmentService assessments;
    @Autowired private TenantService tenantService;
    @Autowired private JdbcTemplate jdbc;

    @BeforeEach
    void noActiveCbom() {
        inTenant(() -> jdbc.update("update bom_ingestion_records set status = 'SUPERSEDED' where bom_type = 'CBOM'"));
        inTenant(() -> jdbc.update("delete from cbom_policy_state"));
        inTenant(() -> jdbc.update("delete from ingestion_jobs"));
    }

    @Test
    void aTenantOnTheLivePackageGetsNoWorkAndAnOlderOneIsMovedWithinTheJobLimit() throws Exception {
        JsonNode initial = rules();
        assertEquals("scoutgrid-baseline", initial.path("packageId").asText());
        assertEquals("2.4.0", initial.path("effectiveVersion").asText());
        assertEquals(List.of("2.4.0", "2.3.0", "2.2.0", "2.1.0", "2.0.0"), initial.path("versions").findValuesAsText("version"));
        assertTrue(initial.path("versions").findValuesAsText("releaseNotes").stream().noneMatch(String::isBlank));
        assertFalse(initial.has("versionPolicy"));
        assertEquals(2048, initial.path("parameters").path("minimumRsaBits").asInt());
        assertEquals(13, initial.path("rules").size(), "every packaged rule is visible to the workspace");

        push("lifecycle-a");
        push("lifecycle-b");
        assertEquals(2L, count("select count(*) from cbom_assessment_runs r join bom_ingestion_records b on b.id = r.bom_id and b.status = 'ACTIVE'"
                + " where r.status = 'SUCCEEDED' and r.rule_package_version = '2.4.0'"));
        assertEquals(new Outcome(true, 0, true), refresh(200), "the first run only records the live library catalog");
        assertEquals(new Outcome(false, 0, true), refresh(200), "a tenant already on the live versions gets no work");
        String updates = "select count(*) from audit_events where action = 'cbom.policy.updated'";
        long updatesBefore = count(updates);
        assertEquals("2.4.0", state());
        assertEquals(0L, jobs());
        assertEquals(0L, count("select count(*) from cbom_rule_selection_history"));

        // The uploads' own assessment jobs, which no worker runs in this test, would count as already queued.
        inTenant(() -> jdbc.update("delete from ingestion_jobs where status = 'QUEUED'"));
        // As an upgrade finds it: no recorded state, and CBOMs last checked with an older package.
        inTenant(() -> jdbc.update("update cbom_assessment_runs set rule_package_version = '2.2.0', rule_package_digest = 'sha256:older'"));
        inTenant(() -> jdbc.update("delete from cbom_policy_state"));
        assertEquals(new Outcome(true, 1, false), refresh(1));
        assertEquals("2.2.0", state(), "the update is recorded only when every CBOM is queued");
        assertEquals(new Outcome(true, 1, true), refresh(200));
        assertEquals("2.4.0", state());
        assertEquals(2L, jobs());
        assertEquals(new Outcome(false, 0, true), refresh(200), "repeating it changes nothing");

        JsonNode recorded = rules().path("history").get(0);
        assertEquals("ROLLOUT_UPGRADE", recorded.path("action").asText());
        assertEquals("2.2.0", recorded.path("fromVersion").asText());
        assertEquals("2.4.0", recorded.path("toVersion").asText());
        assertEquals(updatesBefore + 1, count(updates));

        // The local API-key identity has no direct tenant membership, so it cannot change rules.
        mockMvc.perform(asPlatformOwner(authedPut("/api/bom/cbom/governance/rules"))
                        .contentType("application/json").content("{\"parameters\":{\"minimumRsaBits\":3072},\"reason\":\"raise\"}"))
                .andExpect(status().isForbidden());
        assertEquals(1L, count("select count(*) from cbom_rule_selection_history"));
    }

    @Test
    void aNewProfileOrLibraryCatalogVersionRefreshesResultsFromTheOldOne() throws Exception {
        push("policy-versions");
        refresh(200);
        String recorded = "select profile_id || '@' || profile_version || ' ' || library_catalog_version from ";
        assertEquals("NIST-IR-8547@1 2", text(recorded + "cbom_assessment_runs order by created_at desc limit 1"));
        assertEquals("NIST-IR-8547@1 2", text(recorded + "cbom_application_readiness limit 1"));
        assertEquals("2.4.0 2048", text("select rule_package_version || ' ' || (policy_inputs->'parameters'->>'minimumRsaBits') from cbom_application_readiness limit 1"));
        inTenant(() -> jdbc.update("delete from ingestion_jobs where status = 'QUEUED'"));
        long applications = count("select count(*) from cbom_application_readiness");
        long cboms = count("select count(*) from bom_ingestion_records where bom_type = 'CBOM' and status = 'ACTIVE'");

        // Results of library catalog version 1 are computed again with version 2; no CBOM is.
        inTenant(() -> jdbc.update("update cbom_policy_state set library_version = 1"));
        inTenant(() -> jdbc.update("update cbom_application_readiness set library_catalog_version = 1"));
        assertEquals(new Outcome(true, 0, true), refresh(200));
        assertEquals(applications, count("select count(*) from cbom_application_readiness where library_catalog_version = 2"));

        // A profile the tenant did not select changes nothing for it.
        inTenant(() -> jdbc.update("update cbom_policy_state set profile_versions = replace(profile_versions, 'CNSA-2.0@2', 'CNSA-2.0@1')"));
        inTenant(() -> jdbc.update("update cbom_assessment_runs set profile_version = 0"));
        assertEquals(new Outcome(true, 0, true), refresh(200));

        // Its own profile checks every CBOM again.
        inTenant(() -> jdbc.update("update cbom_policy_state set profile_versions = replace(profile_versions, 'NIST-IR-8547@1', 'NIST-IR-8547@0')"));
        assertEquals(new Outcome(true, (int) cboms, true), refresh(200));
        assertEquals(new Outcome(false, 0, true), refresh(200));

        // Results from before the versions were recorded came from version 1: an upgrade checks no CBOM and
        // computes readiness once with the live library catalog.
        inTenant(() -> jdbc.update("delete from ingestion_jobs where status = 'QUEUED'"));
        inTenant(() -> jdbc.update("update cbom_assessment_runs set profile_id = null, profile_version = null, library_catalog_version = null"));
        inTenant(() -> jdbc.update("update cbom_application_readiness set library_catalog_version = null, rule_package_version = null"));
        inTenant(() -> jdbc.update("delete from cbom_policy_state"));
        assertEquals(new Outcome(true, 0, true), refresh(200));
        assertEquals(applications, count("select count(*) from cbom_application_readiness where library_catalog_version = 2"));
        assertEquals(new Outcome(false, 0, true), refresh(200));

        mockMvc.perform(asPlatformOwner(authedGet("/api/platform/crypto-library-catalog"))).andExpect(status().isOk());
        mockMvc.perform(asPlatformOwner(authedPut("/api/platform/crypto-library-catalog")).contentType("application/json").content("[]"))
                .andExpect(status().is4xxClientError());
    }

    private String text(String sql) { return inTenant(() -> jdbc.queryForObject(sql, String.class)); }

    private void push(String application) throws Exception {
        UUID bomId = UUID.fromString(objectMapper.readTree(mockMvc.perform(asPlatformOwner(authedPost("/api/bom/ingest?bomType=CBOM&assetType=APPLICATION"))
                        .param("assetName", application).param("assetIdentifier", application).contentType(MediaType.APPLICATION_JSON).content("""
                        {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"cryptographic-asset","name":"MD5",
                         "bom-ref":"md5","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash"}}}]}
                        """)).andExpect(status().is2xxSuccessful()).andReturn().getResponse().getContentAsString()).path("bomId").asText());
        inTenant(() -> assessments.assess(tenantService.getDefaultTenant(), bomId));
    }

    private Outcome refresh(int limit) { return refresh.refresh(tenantService.getDefaultTenant(), limit); }

    private String state() { return inTenant(() -> jdbc.queryForObject("select package_version from cbom_policy_state", String.class)); }

    private long jobs() { return count("select count(*) from ingestion_jobs where requested_by = 'cbom-policy-refresh'"); }

    private long count(String sql) { return inTenant(() -> jdbc.queryForObject(sql, Long.class)); }

    private JsonNode rules() throws Exception {
        return objectMapper.readTree(mockMvc.perform(asPlatformOwner(authedGet("/api/bom/cbom/governance/rules")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    private <T> T inTenant(Supplier<T> work) {
        Tenant tenant = tenantService.getDefaultTenant();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            return work.get();
        } finally {
            TenantContext.clear();
        }
    }
}
