package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.BusinessCriticality;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.RiskPolicyPresets;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.service.FindingRiskAttributes.AiContext;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class FindingsScoreServiceTest {

    private static final String DEFAULT = RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON;

    private FindingsScoreService service;

    @BeforeEach
    void setUp() {
        service = new FindingsScoreService(new ObjectMapper());
    }

    // ── points model ──────────────────────────────────────────────────────────

    @Test
    void returnsZeroForEmptyOrInvalidConfig() {
        FindingRiskAttributes attrs = cve("CRITICAL", true, null);
        assertThat(service.score("[]", attrs)).isEqualTo(FindingRisk.NONE);
        assertThat(service.score(null, attrs)).isEqualTo(FindingRisk.NONE);
        assertThat(service.score("  ", attrs)).isEqualTo(FindingRisk.NONE);
        assertThat(service.score("{not valid json}", attrs)).isEqualTo(FindingRisk.NONE);
    }

    @Test
    void perColumnHighestMatchingPointsCountAndColumnsAdd() {
        String config = """
                [{"table":"VULNERABILITY","column":"epssScore",
                  "values":[{"operator":">=","value":"0.1","points":1},{"operator":">=","value":"0.5","points":2}]},
                 {"table":"VULNERABILITY","column":"isInKev","values":[{"operator":"=","value":"true","points":3}]}]
                """;
        FindingRisk risk = service.score(config, cve("HIGH", true, 0.7));
        assertEquals(5.0, risk.score(), 0.001);
        assertThat(risk.reasons()).extracting(FindingRisk.Reason::option, FindingRisk.Reason::points)
                .containsExactly(org.assertj.core.groups.Tuple.tuple("VULNERABILITY.isInKev", 3.0),
                        org.assertj.core.groups.Tuple.tuple("VULNERABILITY.epssScore", 2.0));
        assertThat(risk.reasons().get(1).actual()).isEqualTo(0.7);
        assertThat(risk.reasons().get(1).value()).isEqualTo("0.5");
    }

    @Test
    void totalIsCappedAtTen() {
        String config = """
                [{"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"CRITICAL","points":7}]},
                 {"table":"VULNERABILITY","column":"isInKev","values":[{"operator":"is","value":"true","points":8}]}]
                """;
        assertEquals(10.0, service.score(config, cve("CRITICAL", true, null)).score(), 0.001);
    }

    @Test
    void floorRaisesRiskAndIsReported() {
        String config = """
                [{"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"LOW","points":1}]},
                 {"table":"SOFTWARE","column":"malicious","values":[{"operator":"=","value":"true","floor":9}]}]
                """;
        Vulnerability mal = vuln("LOW", false, null);
        mal.setExternalId("MAL-2026-1234");
        FindingRisk risk = service.score(config, FindingRiskAttributes.builder().vulnerability(mal, null).build());
        assertEquals(9.0, risk.score(), 0.001);
        assertThat(risk.reasons().get(0).option()).isEqualTo("SOFTWARE.malicious");
        assertThat(risk.reasons().get(0).floor()).isEqualTo(9.0);
        assertThat(risk.reasons().get(0).points()).isZero();

        Vulnerability plain = vuln("LOW", false, null);
        plain.setExternalId("CVE-2026-1");
        assertEquals(1.0, service.score(config,
                FindingRiskAttributes.builder().vulnerability(plain, null).build()).score(), 0.001);
    }

    @Test
    void rangeConditionAndsBothBounds() {
        String config = """
                [{"table":"VULNERABILITY","column":"cvssScore",
                  "values":[{"operator":">","value":"6","operator2":"<=","value2":"8","points":3}]}]
                """;
        Vulnerability inRange = vuln("HIGH", false, null);
        inRange.setCvssScore(7.5);
        Vulnerability tooHigh = vuln("CRITICAL", false, null);
        tooHigh.setCvssScore(9.5);
        assertEquals(3.0, service.score(config, FindingRiskAttributes.builder().vulnerability(inRange, null).build())
                .score(), 0.001);
        assertEquals(0.0, service.score(config, FindingRiskAttributes.builder().vulnerability(tooHigh, null).build())
                .score(), 0.001);
    }

    @Test
    void absentAttributeMatchesNoRuleNotEvenNegativeOnes() {
        String config = """
                [{"table":"AI_CONTEXT","column":"secretAccess","values":[{"operator":"is not","value":"true","points":2}]},
                 {"table":"ASSET","column":"environment","values":[{"operator":"!=","value":"prod","points":2}]}]
                """;
        assertThat(service.score(config, cve("HIGH", false, null))).isEqualTo(FindingRisk.NONE);
    }

    @Test
    void listAttributeMatchesAnyItemForPositiveAndAllForNegative() {
        FindingRiskAttributes attrs = FindingRiskAttributes.builder()
                .frameworks(List.of("OWASP-LLM-TOP-10", "NIST-AI-RMF")).build();
        assertEquals(2.0, service.score("""
                [{"table":"FINDING","column":"framework","values":[{"operator":"is","value":"nist-ai-rmf","points":2}]}]
                """, attrs).score(), 0.001);
        assertEquals(0.0, service.score("""
                [{"table":"FINDING","column":"framework","values":[{"operator":"is not","value":"NIST-AI-RMF","points":2}]}]
                """, attrs).score(), 0.001);
    }

    @Test
    void scoresFindingWithoutVulnerabilityOrComponent() {
        Finding finding = new Finding();
        finding.setFindingKind("AI_POSTURE");
        String config = """
                [{"table":"FINDING","column":"kind","values":[{"operator":"is","value":"AI_POSTURE","points":2}]},
                 {"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"HIGH","points":3}]}]
                """;
        assertEquals(2.0, service.score(config, service.attributes(finding)).score(), 0.001);
    }

    // ── every option ──────────────────────────────────────────────────────────

    static Stream<Arguments> options() {
        Vulnerability v = vuln("HIGH", true, 0.42);
        v.setCvssScore(8.1);
        v.setAttackVector("NETWORK");
        v.setExternalId("MAL-2026-9");
        Asset asset = new Asset();
        asset.setBusinessCriticality(BusinessCriticality.CRITICAL);
        asset.setEnvironment("prod");
        asset.setType(AssetType.HOST);
        asset.setCloudProvider("aws");
        asset.setOwnerTeam("Free text label");
        InventoryComponent comp = new InventoryComponent();
        comp.setEcosystem("pypi");
        comp.setPackageName("litellm");
        comp.setVersion("1.40.0");
        comp.setPurl("pkg:pypi/litellm@1.40.0");
        comp.setIsEol(true);
        AiContext ctx = new AiContext(true, false, true, true, true, true, true, true, "CRITICAL");
        FindingRiskAttributes all = FindingRiskAttributes.builder()
                .vulnerability(v, null).asset(asset).resolvedOwnerTeam("Payments").component(comp)
                .findingKind("VULNERABILITY").ruleSeverity("HIGH").frameworks(List.of("OWASP-LLM-TOP-10"))
                .aiContext(ctx).build();
        return Stream.of(
                Arguments.of(all, "VULNERABILITY.severity", "is", "HIGH"),
                Arguments.of(all, "VULNERABILITY.cvssScore", ">=", "8"),
                Arguments.of(all, "VULNERABILITY.epssScore", ">=", "0.4"),
                Arguments.of(all, "VULNERABILITY.isInKev", "=", "true"),
                Arguments.of(all, "VULNERABILITY.attackVector", "is", "NETWORK"),
                Arguments.of(all, "ASSET.businessCriticality", "is", "CRITICAL"),
                Arguments.of(all, "ASSET.environment", "is", "prod"),
                Arguments.of(all, "ASSET.assetType", "is", "HOST"),
                Arguments.of(all, "ASSET.cloudProvider", "is", "aws"),
                Arguments.of(all, "ASSET.owner", "is", "Payments"),
                Arguments.of(all, "ASSET.internetFacing", "=", "true"),
                Arguments.of(all, "SOFTWARE.name", "is", "litellm"),
                Arguments.of(all, "SOFTWARE.version", "is", "1.40.0"),
                Arguments.of(all, "SOFTWARE.packageType", "is", "pypi"),
                Arguments.of(all, "SOFTWARE.isEol", "=", "true"),
                Arguments.of(all, "SOFTWARE.purl", "contains", "litellm"),
                Arguments.of(all, "SOFTWARE.aiSoftwareClass", "is", "AI_GATEWAY"),
                Arguments.of(all, "SOFTWARE.malicious", "=", "true"),
                Arguments.of(all, "AI_CONTEXT.internetReachable", "=", "true"),
                Arguments.of(all, "AI_CONTEXT.publicAccessConfigured", "=", "false"),
                Arguments.of(all, "AI_CONTEXT.secretAccess", "=", "true"),
                Arguments.of(all, "AI_CONTEXT.sensitiveData", "=", "true"),
                Arguments.of(all, "AI_CONTEXT.externalFacingAgent", "=", "true"),
                Arguments.of(all, "AI_CONTEXT.autonomousExecution", "=", "true"),
                Arguments.of(all, "AI_CONTEXT.privilegedIdentity", "=", "true"),
                Arguments.of(all, "AI_CONTEXT.onValidatedExposurePath", "=", "true"),
                Arguments.of(all, "AI_CONTEXT.exposurePathSeverity", "is", "CRITICAL"),
                Arguments.of(all, "FINDING.kind", "is", "VULNERABILITY"),
                Arguments.of(all, "FINDING.ruleSeverity", "is", "HIGH"),
                Arguments.of(all, "FINDING.framework", "is", "OWASP-LLM-TOP-10"));
    }

    @ParameterizedTest(name = "{1} {2} {3}")
    @MethodSource("options")
    void eachOptionMatchesItsValueAndIsAbsentWhenUnknown(FindingRiskAttributes attrs, String option,
                                                         String operator, String value) {
        String[] parts = option.split("\\.");
        String config = "[{\"table\":\"" + parts[0] + "\",\"column\":\"" + parts[1] + "\",\"values\":[{\"operator\":\""
                + operator + "\",\"value\":\"" + value + "\",\"points\":1.5}]}]";
        service.validateConfig(config);
        FindingRisk risk = service.score(config, attrs);
        assertEquals(1.5, risk.score(), 0.001);
        assertThat(risk.reasons()).singleElement().satisfies(r -> {
            assertThat(r.option()).isEqualTo(option);
            assertThat(r.points()).isEqualTo(1.5);
        });
        assertThat(FindingRiskAttributes.OPTIONS).contains(option);
        assertThat(service.score(config, FindingRiskAttributes.builder().build())).isEqualTo(FindingRisk.NONE);
    }

    @Test
    void ownerIsTheResolvedTeamNotTheCmdbLabel() {
        Asset asset = new Asset();
        asset.setOwnerTeam("Payments");
        String config = """
                [{"table":"ASSET","column":"owner","values":[{"operator":"is","value":"Payments","points":2}]}]
                """;
        assertEquals(0.0, service.score(config, FindingRiskAttributes.builder().asset(asset).build()).score(), 0.001);
        assertEquals(2.0, service.score(config, FindingRiskAttributes.builder().asset(asset)
                .resolvedOwnerTeam("Payments").build()).score(), 0.001);
    }

    @Test
    void exploitExistsIsNoLongerAnOption() {
        assertThat(FindingRiskAttributes.OPTIONS).doesNotContain("VULNERABILITY.exploitExists");
        assertThat(cve("HIGH", true, null).asMap()).doesNotContainKey("VULNERABILITY.exploitExists");
    }

    @Test
    void internetFacingComesOnlyFromAiContext() {
        Asset asset = new Asset();
        assertThat(FindingRiskAttributes.builder().asset(asset).build().get("ASSET.internetFacing")).isNull();
        assertThat(FindingRiskAttributes.builder().aiContext(context(null, true, null, null)).build()
                .get("ASSET.internetFacing")).isEqualTo(true);
        assertThat(FindingRiskAttributes.builder().aiContext(context(false, false, null, null)).build()
                .get("ASSET.internetFacing")).isEqualTo(false);
        assertThat(FindingRiskAttributes.builder().aiContext(context(false, null, null, null)).build()
                .get("ASSET.internetFacing")).isNull();
    }

    // ── default configuration and the plan's worked examples ─────────────────

    @Test
    void defaultConfigurationIsValid() {
        service.validateConfig(DEFAULT);
    }

    @Test
    void workedExampleHighCveWithoutContextScoresThree() {
        assertEquals(3.0, service.score(DEFAULT, cve("HIGH", false, null)).score(), 0.001);
    }

    @Test
    void workedExampleKevCveOnReachableSecretHoldingGatewayScoresNinePointFive() {
        FindingRiskAttributes attrs = FindingRiskAttributes.builder()
                .vulnerability(vuln("HIGH", true, null), null).findingKind("VULNERABILITY")
                .aiContext(context(true, null, true, null)).build();
        FindingRisk risk = service.score(DEFAULT, attrs);
        assertEquals(9.5, risk.score(), 0.001);
        assertThat(risk.reasons()).extracting(FindingRisk.Reason::option).containsExactly(
                "VULNERABILITY.severity", "VULNERABILITY.isInKev", "ASSET.internetFacing", "AI_CONTEXT.secretAccess");
    }

    @Test
    void workedExampleHighAiPolicyViolationOnReachableSensitiveSystemScoresSixPointFive() {
        FindingRiskAttributes attrs = FindingRiskAttributes.builder()
                .findingKind("AI_POSTURE").ruleSeverity("HIGH")
                .aiContext(context(true, null, null, true)).build();
        assertEquals(6.5, service.score(DEFAULT, attrs).score(), 0.001);
    }

    @Test
    void sameCveRanksHigherOnExposedSystemThanIsolatedOne() {
        FindingRiskAttributes isolated = FindingRiskAttributes.builder()
                .vulnerability(vuln("HIGH", true, null), null)
                .aiContext(new AiContext(false, false, false, false, false, false, false, false, null)).build();
        FindingRiskAttributes exposed = FindingRiskAttributes.builder()
                .vulnerability(vuln("HIGH", true, null), null).aiContext(context(true, null, true, null)).build();
        assertThat(service.score(DEFAULT, exposed).score()).isGreaterThan(service.score(DEFAULT, isolated).score());
    }

    @Test
    void defaultMaliciousPackageScoresTen() {
        Vulnerability mal = vuln("LOW", false, null);
        mal.setExternalId("MAL-2026-1");
        assertEquals(10.0, service.score(DEFAULT,
                FindingRiskAttributes.builder().vulnerability(mal, null).build()).score(), 0.001);
    }

    @Test
    void defaultEpssAndCriticalityAndEolPoints() {
        Asset asset = new Asset();
        asset.setBusinessCriticality(BusinessCriticality.HIGH);
        InventoryComponent comp = new InventoryComponent();
        comp.setIsEol(true);
        FindingRiskAttributes attrs = FindingRiskAttributes.builder()
                .vulnerability(vuln("MEDIUM", false, 0.12), null).asset(asset).component(comp).build();
        // MEDIUM 2 + EPSS >= 0.1 1 + criticality HIGH 0.5 + EOL 0.5
        assertEquals(4.0, service.score(DEFAULT, attrs).score(), 0.001);
    }

    // ── validation ────────────────────────────────────────────────────────────

    @Test
    void validationRejectsRetiredWeightUnknownOptionsAndBadPoints() {
        assertThatThrownBy(() -> service.validateConfig("""
                [{"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"HIGH","weight":0.3}]}]
                """)).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("weight");
        assertThatThrownBy(() -> service.validateConfig("""
                [{"table":"VULNERABILITY","column":"exploitExists","values":[{"operator":"=","value":"true","points":1}]}]
                """)).hasMessageContaining("VULNERABILITY.exploitExists");
        assertThatThrownBy(() -> service.validateConfig("""
                [{"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"HIGH","points":11}]}]
                """)).hasMessageContaining("outside 0–10");
        assertThatThrownBy(() -> service.validateConfig("""
                [{"table":"VULNERABILITY","column":"severity","values":[{"operator":"like","value":"HIGH","points":1}]}]
                """)).hasMessageContaining("operator");
        assertThatThrownBy(() -> service.validateConfig("""
                [{"table":"VULNERABILITY","column":"severity","values":[{"operator":"is","value":"HIGH"}]}]
                """)).hasMessageContaining("no points or floor");
        assertThatThrownBy(() -> service.validateConfig("{}")).hasMessageContaining("list");
    }

    @Test
    void validationAllowsThirtyRulesButNotMore() {
        String rule = "{\"table\":\"VULNERABILITY\",\"column\":\"severity\",\"values\":[{\"operator\":\"is\","
                + "\"value\":\"HIGH\",\"points\":0.1}]}";
        service.validateConfig("[" + String.join(",", java.util.Collections.nCopies(30, rule)) + "]");
        assertThatThrownBy(() -> service.validateConfig(
                "[" + String.join(",", java.util.Collections.nCopies(31, rule)) + "]"))
                .hasMessageContaining("more than 30");
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    private static AiContext context(Boolean reachable, Boolean publicAccess, Boolean secret, Boolean sensitive) {
        return new AiContext(reachable, publicAccess, secret, sensitive, null, null, null, null, null);
    }

    private static FindingRiskAttributes cve(String severity, boolean kev, Double epss) {
        return FindingRiskAttributes.builder().vulnerability(vuln(severity, kev, epss), null)
                .findingKind("VULNERABILITY").build();
    }

    private static Vulnerability vuln(String severity, boolean kev, Double epss) {
        Vulnerability vuln = new Vulnerability();
        vuln.setSeverity(severity);
        vuln.setInKev(kev);
        vuln.setEpssScore(epss);
        return vuln;
    }
}
