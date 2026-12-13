package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.RiskPolicy;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.RiskPolicyRequest;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Phase 3 step 3: tenant V100 columns, the single Risk write path (reasons stored as jsonb and compared after the
 * round trip) and the deadline rule: a band change moves the deadline from the clock start, a breached deadline stays
 * breached, a person's due date and a paused exposure clock are kept, and a configuration save moves the version.
 */
@PostgresIntegrationTest
class FindingRiskServicePostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_risk_service");

    /** Points that put a KEV finding in the critical band (9+). */
    private static final String KEV_CRITICAL = """
            [{"table":"VULNERABILITY","column":"isInKev","values":[{"operator":"=","value":"true","points":9.5}]},
             {"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"LOW","points":1}]}]
            """;
    /** The same rules without KEV: the finding drops to the low band. */
    private static final String LOW_ONLY = """
            [{"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"LOW","points":1}]}]
            """;

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private RiskPolicyService riskPolicies;
    @Autowired private FindingsScoreRecomputeService recompute;
    @Autowired private FindingDeltaQueueService deltaQueue;
    @Autowired private FindingRiskService risks;
    @Autowired private FindingListProjectionService projections;
    @Autowired private FindingRepository findings;
    @Autowired private TransactionTemplate transactions;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private FindingQueryService findingQueries;
    @Autowired private com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService aiApi;

    private Tenant tenant;

    @BeforeEach
    void setUp() {
        String slug = "riskw-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void v100AddsRiskColumnsWithDefaults() {
        UUID id = cveFinding(Instant.now(), true);
        assertThat(jdbc.queryForObject("SELECT risk_reasons::text FROM findings WHERE id = ?", String.class, id))
                .isEqualTo("[]");
        assertThat(jdbc.queryForObject("SELECT due_at_manual FROM findings WHERE id = ?", Boolean.class, id)).isFalse();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM information_schema.columns WHERE table_schema = ? "
                + "AND table_name = 'findings' AND column_name IN ('risk_config_version','risk_scored_at',"
                + "'risk_context_valid_until','sla_started_at')", Integer.class, tenant.getSchemaName())).isEqualTo(4);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM information_schema.columns WHERE table_schema = ? "
                + "AND table_name = 'finding_list_projection' AND column_name = 'risk_reasons'", Integer.class,
                tenant.getSchemaName())).isEqualTo(1);
        assertThat(riskPolicies.getOrCreate(tenant).getFindingsScoreVersion()).isEqualTo(1);
    }

    @Test
    void storedReasonsSurviveTheJsonbRoundTripAndReachTheProjection() {
        UUID id = cveFinding(Instant.now(), true);
        RiskPolicy policy = riskPolicies.getOrCreate(tenant);

        boolean first = transactions.execute(status -> {
            Finding finding = findings.findById(id).orElseThrow();
            return risks.apply(finding, policy, Instant.now());
        });
        Boolean second = transactions.execute(status -> {
            Finding finding = findings.findById(id).orElseThrow();
            return risks.apply(finding, policy, Instant.now());
        });

        assertThat(first).isTrue();
        assertThat(second).as("an unchanged rescore writes nothing").isFalse();
        Finding stored = transactions.execute(status -> findings.findById(id).orElseThrow());
        // Default configuration: LOW 1 + KEV 3.
        assertThat(stored.getRiskScore()).isEqualTo(4.0);
        assertThat(stored.getRiskConfigVersion()).isEqualTo(1);
        assertThat(stored.getRiskScoredAt()).isNotNull();
        JsonNode reasons = tree(stored.getRiskReasons());
        assertThat(reasons).hasSize(2);
        assertThat(reasons.get(0).path("option").asText()).isEqualTo("VULNERABILITY.isInKev");
        assertThat(reasons.get(0).path("points").asDouble()).isEqualTo(3.0);

        projections.refreshTenant(tenant);
        enter();
        assertThat(jdbc.queryForObject("SELECT jsonb_array_length(risk_reasons) FROM finding_list_projection "
                + "WHERE finding_id = ?", Integer.class, id)).isEqualTo(2);
    }

    @Test
    void bandChangeMovesTheDeadlineAndALowerBandReturnsItWhileNotBreached() {
        Instant firstObserved = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        UUID id = cveFinding(firstObserved, true);

        saveConfig(LOW_ONLY);
        assertThat(dueAt(id)).isEqualTo(firstObserved.plus(Duration.ofDays(60)));

        saveConfig(KEV_CRITICAL);
        assertThat(riskScore(id)).isEqualTo(10.0);
        assertThat(dueAt(id)).as("critical band: 7 days from first observed").isEqualTo(firstObserved.plus(Duration.ofDays(7)));

        saveConfig(LOW_ONLY);
        assertThat(riskScore(id)).isEqualTo(1.0);
        assertThat(dueAt(id)).as("not yet breached: the lower band applies again")
                .isEqualTo(firstObserved.plus(Duration.ofDays(60)));
    }

    @Test
    void breachedFindingStaysBreachedWhenItsBandDrops() {
        Instant firstObserved = Instant.now().minus(Duration.ofDays(20)).truncatedTo(ChronoUnit.SECONDS);
        UUID id = cveFinding(firstObserved, true);

        saveConfig(KEV_CRITICAL);
        Instant breached = firstObserved.plus(Duration.ofDays(7));
        assertThat(dueAt(id)).as("a higher band can put the deadline in the past").isEqualTo(breached);

        saveConfig(LOW_ONLY);
        assertThat(riskScore(id)).isEqualTo(1.0);
        assertThat(dueAt(id)).as("a lower band never un-breaches").isEqualTo(breached);
    }

    @Test
    void manualDueDateAndPausedExposureClockAreKept() {
        Instant manualDue = Instant.now().plus(Duration.ofDays(3)).truncatedTo(ChronoUnit.SECONDS);
        UUID manual = cveFinding(Instant.now(), true);
        jdbc.update("UPDATE findings SET due_at = ?, due_at_manual = true WHERE id = ?", Timestamp.from(manualDue), manual);
        UUID paused = aiFinding("AI_EXPOSURE", "CRITICAL");
        jdbc.update("UPDATE findings SET workflow_class = 'NEEDS_EVIDENCE', due_at = NULL WHERE id = ?", paused);

        saveConfig(KEV_CRITICAL);

        assertThat(riskScore(manual)).isEqualTo(10.0);
        assertThat(dueAt(manual)).isEqualTo(manualDue);
        assertThat(dueAt(paused)).isNull();
    }

    @Test
    void aiFindingIsScoredByTheConfigurationAndClockRestartIsHonoured() {
        UUID id = aiFinding("AI_POSTURE", "HIGH");
        Instant restarted = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        jdbc.update("UPDATE findings SET first_observed_at = now() - interval '90 days', sla_started_at = ? WHERE id = ?",
                Timestamp.from(restarted), id);

        int queued = recompute.recomputeAll(tenant);
        drain();

        assertThat(queued).isEqualTo(1);
        assertThat(riskScore(id)).as("default configuration: rule severity HIGH 3").isEqualTo(3.0);
        assertThat(dueAt(id)).as("low band from the restarted clock").isEqualTo(restarted.plus(Duration.ofDays(60)));
        assertThat(jdbc.queryForObject("SELECT risk_reasons->0->>'option' FROM findings WHERE id = ?", String.class, id))
                .isEqualTo("FINDING.ruleSeverity");
    }

    @Test
    void savingADifferentConfigurationMovesTheVersionAndInvalidOnesAreRejected() {
        int before = riskPolicies.getOrCreate(tenant).getFindingsScoreVersion();
        saveConfig(LOW_ONLY);
        int after = riskPolicies.getOrCreate(tenant).getFindingsScoreVersion();
        saveConfig(LOW_ONLY);
        assertThat(after).isEqualTo(before + 1);
        assertThat(riskPolicies.getOrCreate(tenant).getFindingsScoreVersion()).as("same configuration").isEqualTo(after);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> riskPolicies.update(tenant, request(
                "[{\"table\":\"VULNERABILITY\",\"column\":\"severity\",\"values\":[{\"operator\":\"is\",\"value\":\"LOW\",\"weight\":0.1}]}]")))
                .isInstanceOf(org.springframework.web.server.ResponseStatusException.class);
    }

    /** Phase 3 step 5: the stored reasons, scoring time and deadline reach the finding and AI finding APIs. */
    @Test
    void reasonsReachTheFindingAndAiFindingResponsesAndThePolicyNamesItsPreset() {
        UUID cve = cveFinding(Instant.now(), true);
        UUID ai = aiFinding("AI_POSTURE", "HIGH");
        jdbc.update("INSERT INTO finding_subjects (id, finding_id, subject_type, subject_id, subject_role) "
                + "VALUES (gen_random_uuid(), ?, 'ARTIFACT', gen_random_uuid(), 'PRIMARY')", ai);
        recompute.recomputeAll(tenant);
        drain();

        var cveResponse = findingQueries.listByTenant(tenant).stream()
                .filter(response -> response.id().equals(cve)).findFirst().orElseThrow();
        enter();
        assertThat(cveResponse.riskScore()).isEqualTo(4.0);
        assertThat(cveResponse.riskScoredAt()).isNotNull();
        assertThat(cveResponse.riskReasons()).extracting(FindingRisk.Reason::option)
                .containsExactly("VULNERABILITY.isInKev", "VULNERABILITY.severity");
        assertThat(FindingRiskReasons.summary(cveResponse.riskScore(), cveResponse.riskReasons()))
                .isEqualTo("Risk 4.0: In CISA KEV +3, Severity LOW +1");

        TenantContext.clear();
        var aiResponse = aiApi.finding(tenant, ai);
        enter();
        assertThat(aiResponse.riskScore()).isEqualTo(3.0);
        assertThat(aiResponse.riskReasons()).singleElement()
                .satisfies(reason -> {
                    assertThat(reason.option()).isEqualTo("FINDING.ruleSeverity");
                    assertThat(reason.points()).isEqualTo(3.0);
                });
        assertThat(aiResponse.dueAt()).isNotNull();
        assertThat(aiResponse.severity()).as("rule severity, not derived from Risk").isEqualTo("HIGH");

        var policy = riskPolicies.get(tenant);
        assertThat(policy.findingsScoreVersion()).isEqualTo(1);
        assertThat(policy.recommendedFindingsScoreConfig())
                .isEqualTo(com.prototype.vulnwatch.domain.RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON);
    }

    // ── fixtures ──────────────────────────────────────────────────────────────

    /** A configuration save queues every open finding; the queue worker rescores them. */
    private void saveConfig(String config) {
        riskPolicies.update(tenant, request(config));
        recompute.recomputeAll(tenant);
        drain();
    }

    private void drain() {
        for (int i = 0; i < 5; i++) deltaQueue.processPendingDeltas();
        enter();
    }

    private static RiskPolicyRequest request(String config) {
        return new RiskPolicyRequest(null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, config, null, null, null);
    }

    private double riskScore(UUID id) {
        return jdbc.queryForObject("SELECT risk_score FROM findings WHERE id = ?", Double.class, id);
    }

    private Instant dueAt(UUID id) {
        Timestamp due = jdbc.queryForObject("SELECT due_at FROM findings WHERE id = ?", Timestamp.class, id);
        return due == null ? null : due.toInstant();
    }

    private UUID cveFinding(Instant firstObserved, boolean kev) {
        UUID vulnerability = UUID.randomUUID();
        String cve = "CVE-2026-" + (10000 + (int) (Math.random() * 89999));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Risk fixture', 'LOW', ?, now(), now())""", vulnerability, cve, kev));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerability_intel_observations (id, vulnerability_id, source_system, source_record_id,
                    severity, in_kev, observed_at, last_seen_at, created_at, updated_at)
                VALUES (gen_random_uuid(), ?, 'NVD', ?, 'LOW', ?, now(), now(), now(), now())""", vulnerability, cve, kev));
        enter();
        UUID asset = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) "
                + "VALUES (?, 'MEDIUM', now(), ?, ?, 'ACTIVE', 'HOST')", asset, "host-" + asset, "host-" + asset);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                    risk_score, confidence_score, status, finding_kind, vulnerability_id, asset_id, first_observed_at)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 0, 0.9, 'OPEN', 'VULNERABILITY', ?, ?, ?)""",
                id, tenant.getId(), "W-" + id.toString().substring(0, 8), vulnerability, asset,
                Timestamp.from(firstObserved));
        return id;
    }

    private UUID aiFinding(String kind, String severity) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                    risk_score, confidence_score, status, finding_kind, fingerprint, workflow_class, title,
                    severity_override, first_observed_at)
                VALUES (?, ?, now(), now(), 'AI_SECURITY', ?, 'ai-grid-policy', 0, 1.0, 'OPEN', ?, ?, 'POSTURE_FINDING',
                    'AI finding', ?, now())""", id, tenant.getId(), "AW-" + id.toString().substring(0, 8), kind,
                String.format("%064x", Math.abs((long) id.hashCode())), severity);
        return id;
    }

    private JsonNode tree(String json) {
        try {
            return objectMapper.readTree(json);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
