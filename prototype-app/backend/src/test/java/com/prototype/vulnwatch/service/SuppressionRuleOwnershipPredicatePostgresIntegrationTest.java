package com.prototype.vulnwatch.service;

import static com.prototype.vulnwatch.support.AuthRequest.asPlatformOwner;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static com.prototype.vulnwatch.support.AuthRequest.authedPut;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.SuppressionRule;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import com.prototype.vulnwatch.repo.SbomUploadRepository;
import com.prototype.vulnwatch.repo.SuppressionRuleRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.support.FindingWorkspaceSeedSupport;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * MVP 6.14 / 8.5: a suppression rule never keys on ownership. Create and update reject such a predicate with a stable
 * 400 code, the nightly run skips any stored rule that has one, and scoring rules read ASSET.owner as the resolved team.
 */
@PostgresControllerIntegrationTest
class SuppressionRuleOwnershipPredicatePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("suppression_rule_ownership_predicate");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    private static final String OWNER_CONDITION =
            "[{\"table\":\"ASSET\",\"column\":\"owner\",\"operator\":\"=\",\"value\":\"Payments\"}]";
    private static final String SEVERITY_CONDITION =
            "[{\"table\":\"VULNERABILITY\",\"column\":\"severity\",\"operator\":\"=\",\"value\":\"CRITICAL\"}]";

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private TenantService tenants;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantSchemaExecutionService scoped;
    @Autowired private SuppressionRuleService suppression;
    @Autowired private SuppressionRuleRepository rules;
    @Autowired private FindingsScoreService scores;
    @Autowired private AssetRepository assetRepository;
    @Autowired private SbomUploadRepository uploads;
    @Autowired private InventoryComponentRepository components;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private FindingRepository findings;

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void createWithAssetOwnerIs400() throws Exception {
        mvc.perform(asPlatformOwner(authedPost("/api/suppression-rules")).contentType(MediaType.APPLICATION_JSON)
                        .content(body("Owner rule", OWNER_CONDITION)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("SUPPRESSION_RULE_OWNERSHIP_PREDICATE"))
                .andExpect(jsonPath("$.error").value(org.hamcrest.Matchers.containsString("ASSET.owner")));
        mvc.perform(asPlatformOwner(authedPost("/api/suppression-rules")).contentType(MediaType.APPLICATION_JSON)
                        .content(body("Group rule", "[{\"table\":\"ASSET\",\"column\":\"supportGroup\",\"operator\":\"=\",\"value\":\"x\"}]")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("SUPPRESSION_RULE_OWNERSHIP_PREDICATE"));
    }

    @Test
    void updateAddingOwnerFieldIs400() throws Exception {
        String created = mvc.perform(asPlatformOwner(authedPost("/api/suppression-rules")).contentType(MediaType.APPLICATION_JSON)
                        .content(body("Severity rule " + UUID.randomUUID(), SEVERITY_CONDITION)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        String id = json.readTree(created).get("id").asText();

        mvc.perform(asPlatformOwner(authedPut("/api/suppression-rules/{id}", id)).contentType(MediaType.APPLICATION_JSON)
                        .content(body("Severity rule", SEVERITY_CONDITION.replace("]", ",")
                                + "{\"table\":\"ASSET\",\"column\":\"ownerGroup\",\"operator\":\"=\",\"value\":\"x\"}]")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("SUPPRESSION_RULE_OWNERSHIP_PREDICATE"))
                .andExpect(jsonPath("$.error").value(org.hamcrest.Matchers.containsString("ASSET.ownerGroup")));
        // The stored conditions are unchanged (jsonb reorders keys, so compare as trees).
        assertThat(json.readTree(jdbc.queryForObject(
                "SELECT conditions_json FROM suppression_rules WHERE id = ?", String.class, UUID.fromString(id))))
                .isEqualTo(json.readTree(SEVERITY_CONDITION));
    }

    @Test
    void storedRuleWithOwnerFieldIsSkippedByNightlyRun() {
        String slug = "supp-owner-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant tenant = tenants.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(tenant);
        tenant = tenants.resolveTenantUuid(tenant.getId());
        Tenant owned = tenant;
        new FindingWorkspaceSeedSupport(assetRepository, uploads, components, vulnerabilities, findings, scoped, jdbc)
                .seedCriticalWorkspace(owned, 1, 0);
        scoped.run(owned, () -> jdbc.update("UPDATE assets SET owner_team = 'Payments'"));

        // A legacy or test rule saved before the validation existed: it matches the finding by owner.
        UUID ownerRule = store(owned, "Legacy owner rule", OWNER_CONDITION);
        suppression.runAllApprovedRulesNightly();
        assertThat(findingStatus(owned)).isEqualTo("OPEN");
        assertThat(suppressedByRule(owned)).isNull();

        // Control: the same nightly run still applies a rule that has no ownership predicate.
        UUID severityRule = store(owned, "Severity rule", SEVERITY_CONDITION);
        suppression.runAllApprovedRulesNightly();
        assertThat(findingStatus(owned)).isEqualTo("SUPPRESSED");
        assertThat(suppressedByRule(owned)).isEqualTo(severityRule).isNotEqualTo(ownerRule);
    }

    @Test
    void scoringRulesUseTheResolvedOwnerTeamNotTheCmdbLabel() {
        Asset asset = new Asset();
        asset.setOwnerTeam("Payments");
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setSeverity("LOW");
        InventoryComponent component = new InventoryComponent();
        String config = "[{\"table\":\"ASSET\",\"column\":\"owner\",\"values\":"
                + "[{\"operator\":\"is\",\"value\":\"Payments\",\"points\":10}]}]";

        assertThat(scores.score(config, FindingRiskAttributes.builder().vulnerability(vulnerability, null)
                .asset(asset).component(component).build()).score()).isEqualTo(0.0);
        assertThat(scores.score(config, FindingRiskAttributes.builder().vulnerability(vulnerability, null)
                .asset(asset).component(component).resolvedOwnerTeam("Payments").build()).score()).isEqualTo(10.0);
    }

    private UUID store(Tenant tenant, String name, String conditions) {
        return scoped.run(tenant, () -> {
            SuppressionRule rule = new SuppressionRule();
            rule.setTenant(tenant);
            rule.setName(name);
            rule.setState(SuppressionRule.State.APPROVED);
            rule.setRecordType(SuppressionRule.RecordType.FINDING);
            rule.setConditionsJson(conditions);
            rule.setConditionLogic("AND");
            rule.setReason("test fixture");
            return rules.save(rule).getId();
        });
    }

    private String findingStatus(Tenant tenant) {
        return scoped.run(tenant, () -> jdbc.queryForObject("SELECT status FROM findings", String.class));
    }

    private UUID suppressedByRule(Tenant tenant) {
        return scoped.run(tenant, () -> jdbc.queryForObject("SELECT suppressed_by_rule_id FROM findings", UUID.class));
    }

    private static String body(String name, String conditions) throws java.io.IOException {
        return new ObjectMapper().writeValueAsString(java.util.Map.of(
                "name", name, "state", "DRAFT", "recordType", "FINDING", "conditionsJson", conditions,
                "conditionLogic", "AND", "reason", "test"));
    }
}
