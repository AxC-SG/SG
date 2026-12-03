package com.prototype.vulnwatch.aisecurity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ObservationEnvelopeV1;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.RelationshipObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiGridAssessmentService;
import com.prototype.vulnwatch.aisecurity.service.AiGridCapabilityService;
import com.prototype.vulnwatch.aisecurity.service.AiGridRulePreviewService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityAwsConnectorService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityObservationService;
import com.prototype.vulnwatch.aisecurity.service.AiSecuritySyncRunFacade;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.IngestionJobWorkerService;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** Runs the shipped 2.0.0 rules. One problem must make one finding, and unread data must never pass. */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class AiGridProvenRulesPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_grid_s3_rules");
    private static final String BUCKET = "arn:aws:s3:::rule-bucket";
    private static final String KB = "arn:aws:bedrock:us-east-1:123456789012:knowledge-base/kb";
    /** Only these rules are run, so the test stays quick. */
    private static final java.util.Set<String> CHECKED = java.util.stream.Stream.of("005", "006", "008", "009", "013", "017",
            "018", "021", "022", "023", "024", "031", "032", "034", "035", "037", "040", "041", "043", "046", "048", "065",
            "067").map(number -> "AGCF-AWS-" + number).collect(java.util.stream.Collectors.toSet());
    private static final List<String> RULES = List.of("AGCF-AWS-017", "AGCF-AWS-023", "AGCF-AWS-024",
            "AGCF-AWS-043", "AGCF-AWS-046");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private IngestionJobWorkerService ingestionJobWorkerService;
    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;
    @Autowired private TenantService tenants;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantSchemaExecutionService tenantExecution;
    @Autowired private AiSecurityAwsConnectorService connectors;
    @Autowired private AiSecuritySyncRunFacade runs;
    @Autowired private AiSecurityObservationService observations;
    @Autowired private AiGridCapabilityService capabilities;
    @Autowired private AiGridAssessmentService assessments;
    @Autowired private AiGridRulePreviewService previews;
    @Autowired private com.prototype.vulnwatch.aisecurity.service.AiGridHealthCheckService healthChecks;
    @Autowired private NamedParameterJdbcTemplate jdbc;

    @Test
    void previewGivesOneAnswerForEachBucketProblem() {
        Tenant tenant = provision("S3 Preview Co", "s3-preview-co");
        Map<String, UUID> ids = new TreeMap<>();
        for (String rule : RULES) {
            Map<String, Object> settings = "AGCF-AWS-046".equals(rule)
                    ? Map.of("approvedAccounts", "444455556666, 777788889999") : Map.of();
            ids.put(rule, previews.start(rule, new AiGridRulePreviewService.StartCommand("2.0.0",
                    List.of(tenant.getId()), "s3 rules", settings), "platform-owner").id());
        }
        try {
            // Order: 017, 023, 024, 043, 046. "SKIP" means another rule reports the problem.
            scan(tenant, bucket(false, false, List.of(), true), "SCANNED_CLEAN", true);
            assertResults(tenant, ids, "PASS", "PASS", "PASS", "PASS", "PASS");

            scan(tenant, bucket(true, true, List.of(), true), "SCANNED_PII_FOUND", true);
            assertResults(tenant, ids, "SKIP", "PASS", "FAIL", "SKIP", "PASS");

            scan(tenant, bucket(true, true, List.of(), true), "SCANNED_CLEAN", true);
            assertResults(tenant, ids, "FAIL", "PASS", "PASS", "SKIP", "PASS");

            // Public, but sensitivity is not known: 017 reports it and 024 does not guess.
            for (String status : List.of("UNKNOWN", "LOOKUP_FAILED")) {
                scan(tenant, bucket(true, true, List.of(), true), status, true);
                assertResults(tenant, ids, "FAIL", "UNKNOWN", "UNKNOWN", "SKIP", "PASS");
            }
            scan(tenant, bucket(true, true, List.of(), true), "NOT_SCANNED", true);
            assertResults(tenant, ids, "FAIL", "FAIL", "UNKNOWN", "SKIP", "PASS");

            scan(tenant, bucket(false, true, List.of("444455556666"), true), "SCANNED_CLEAN", true);
            assertResults(tenant, ids, "PASS", "PASS", "PASS", "FAIL", "PASS");

            // One unapproved account fails even when the list is not complete; approved ones alone do not pass it.
            scan(tenant, bucket(false, false, List.of("999900001111"), false), "SCANNED_CLEAN", true);
            assertResults(tenant, ids, "PASS", "PASS", "PASS", "PASS", "FAIL");
            scan(tenant, bucket(false, false, List.of("444455556666"), false), "SCANNED_CLEAN", true);
            assertResults(tenant, ids, "PASS", "PASS", "PASS", "PASS", "UNKNOWN");

            // Nothing could be read.
            scan(tenant, Map.of("storeType", "S3"), "SCANNED_CLEAN", true);
            assertResults(tenant, ids, "UNKNOWN", "PASS", "UNKNOWN", "UNKNOWN", "UNKNOWN");

            // Macie collection is off, so "not scanned" is our choice and not the customer's problem.
            scan(tenant, bucket(true, true, List.of(), true), "NOT_SCANNED", false);
            assertEquals("UNKNOWN", result(tenant, ids.get("AGCF-AWS-023")));

            // Old evidence must not pass.
            scan(tenant, bucket(false, false, List.of(), true), "SCANNED_CLEAN", true, Instant.now().minusSeconds(172_800));
            assertTrue(RULES.stream().noneMatch(rule -> "PASS".equals(result(tenant, ids.get(rule)))));

            tenantExecution.run(tenant, () -> assertEquals(0, jdbc.queryForObject(
                    "select count(*) from findings where policy_id in ('AGCF-AWS-023','AGCF-AWS-024','AGCF-AWS-043','AGCF-AWS-046')",
                    Map.of(), Integer.class)));
        } finally {
            ids.values().forEach(id -> previews.end(id, "platform-owner"));
        }
    }

    @Test
    void anApprovedAccountListIsRequired() {
        Tenant tenant = provision("S3 No List Co", "s3-no-list-co");
        UUID id = previews.start("AGCF-AWS-046", new AiGridRulePreviewService.StartCommand("2.0.0",
                List.of(tenant.getId()), "no list"), "platform-owner").id();
        try {
            scan(tenant, bucket(false, false, List.of("444455556666"), true), "SCANNED_CLEAN", true);
            assertEquals("UNKNOWN", result(tenant, id));
            scan(tenant, bucket(false, false, List.of(), true), "SCANNED_CLEAN", true);
            assertEquals("UNKNOWN", result(tenant, id));
        } finally {
            previews.end(id, "platform-owner");
        }
    }

    @Test
    void onePublicBucketMakesOneFindingThatNamesItsAgentsAndKeepsHistory() {
        Tenant tenant = provision("S3 Live Co", "s3-live-co");
        Map<String, Object> open = bucket(true, true, List.of(), true);
        scan(tenant, open, "SCANNED_CLEAN", true);
        // Version 1.0.0 is live and reports the knowledge base.
        assertEquals(List.of("OPEN:AWS_BEDROCK_KNOWLEDGE_BASE"), findings(tenant, "AGCF-AWS-017"));

        List<Map<String, Object>> saved = TenantContext.runAsPlatform(() -> jdbc.queryForList(
                "select policy_id,row_to_json(d)::text saved from platform.ai_grid_policy_distribution d"
                        + " where policy_id in ('AGCF-AWS-017','AGCF-AWS-024','AGCF-AWS-043')", Map.of()));
        try {
            release(tenant, "AGCF-AWS-017", "AGCF-AWS-024", "AGCF-AWS-043");
            scan(tenant, open, "SCANNED_CLEAN", true);
            assertEquals(List.of("AUTO_CLOSED:AWS_BEDROCK_KNOWLEDGE_BASE", "OPEN:AWS_S3_BUCKET"), findings(tenant, "AGCF-AWS-017"));
            assertEquals(List.of(), findings(tenant, "AGCF-AWS-043"));
            assertEquals("AUTO_POLICY_VERSION_SUPERSEDED", closedReason(tenant, "AGCF-AWS-017", "AWS_BEDROCK_KNOWLEDGE_BASE"));
            String evidence = tenantExecution.run(tenant, () -> jdbc.queryForObject(
                    "select evidence::text from findings where policy_id='AGCF-AWS-017' and status='OPEN'", Map.of(), String.class));
            assertTrue(evidence.contains("First agent") && evidence.contains("Second agent"), evidence);

            // Sensitive data is confirmed: 024 takes over and 017 is closed as a duplicate, not as fixed.
            scan(tenant, open, "SCANNED_PII_FOUND", true);
            assertEquals(List.of("OPEN:AWS_S3_BUCKET"), findings(tenant, "AGCF-AWS-024"));
            assertEquals(List.of("AUTO_CLOSED:AWS_BEDROCK_KNOWLEDGE_BASE", "AUTO_CLOSED:AWS_S3_BUCKET"), findings(tenant, "AGCF-AWS-017"));
            assertEquals("AUTO_DUPLICATE", closedReason(tenant, "AGCF-AWS-017", "AWS_S3_BUCKET"));

            // The tenant turns 024 off, so 017 must report the public bucket again.
            tenantExecution.run(tenant, () -> jdbc.update("""
                    insert into ai_grid_policy_selections (tenant_id,policy_id,selection,configuration_source,updated_by)
                    values (:tenant,'AGCF-AWS-024','DISABLED','TENANT_OVERRIDE','test')
                    on conflict (policy_id) do update set selection='DISABLED', configuration_source='TENANT_OVERRIDE'
                    """, Map.of("tenant", tenant.getId())));
            scan(tenant, open, "SCANNED_PII_FOUND", true);
            assertTrue(findings(tenant, "AGCF-AWS-017").contains("OPEN:AWS_S3_BUCKET"));
            assertEquals(List.of("AUTO_CLOSED:AWS_S3_BUCKET"), findings(tenant, "AGCF-AWS-024"));

            // The bucket is fixed.
            scan(tenant, bucket(false, false, List.of(), true), "SCANNED_PII_FOUND", true);
            assertTrue(findings(tenant, "AGCF-AWS-017").contains("RESOLVED:AWS_S3_BUCKET"));
        } finally {
            TenantContext.runAsPlatform(() -> {
                for (Map<String, Object> row : saved) jdbc.update("""
                        update platform.ai_grid_policy_distribution d set available=s.available,
                            default_selection=s.default_selection, rollout_stage=s.rollout_stage,
                            canary_tenant_ids_json=s.canary_tenant_ids_json,
                            pinned_version=s.pinned_version, approved_package_digest=s.approved_package_digest,
                            release_decision_id=s.release_decision_id
                          from json_populate_record(null::platform.ai_grid_policy_distribution, cast(:saved as json)) s
                         where d.policy_id=s.policy_id
                        """, Map.of("saved", row.get("saved")));
                return null;
            });
        }
    }

    @Test
    void roleAndSageMakerRulesJudgeOnlyWhatWasRead() {
        Tenant tenant = provision("Role Rules Co", "role-rules-co");
        String role = "arn:aws:iam::123456789012:role/agent";
        String model = "arn:aws:sagemaker:us-east-1:123456789012:model/m";
        String notebook = "arn:aws:sagemaker:us-east-1:123456789012:notebook-instance/n";
        check(tenant, "AGCF-AWS-040", role, "SUPPORTING_RESOURCE", "AWS_IAM_ROLE", "crossAccountSensitiveAccess", true,
                Map.of("aiRuntimeRole", true, "iamEvidenceAvailable", true));
        check(tenant, "AGCF-AWS-041", role, "SUPPORTING_RESOURCE", "AWS_IAM_ROLE", "unapprovedPrivilegedRoleAccess", true,
                Map.of("aiRuntimeRole", true, "iamEvidenceAvailable", true));
        check(tenant, "AGCF-AWS-065", model, "AI_MODEL", "AWS_SAGEMAKER_MODEL", "sagemakerNetworkIsolationEnabled", false, Map.of());
        check(tenant, "AGCF-AWS-067", notebook, "AI_COMPONENT", "AWS_SAGEMAKER_NOTEBOOK_INSTANCE", "sagemakerRootAccessEnabled", true, Map.of());
    }

    @Test
    void gatewayAndVectorStoreRulesNeverGuess() {
        Tenant tenant = provision("Gateway Rules Co", "gateway-rules-co");
        values(tenant, "AGCF-AWS-031", "AWS_AGENTCORE_GATEWAY", "inboundAuthType",
                Map.of("NONE", "FAIL", "AWS_IAM", "PASS", "CUSTOM_JWT", "PASS", "UNKNOWN", "UNKNOWN", "NEW_TYPE", "UNKNOWN"));
        values(tenant, "AGCF-AWS-032", "AWS_AGENTCORE_GATEWAY_TARGET", "outboundAuthType",
                Map.of("NONE", "FAIL", "OAUTH", "PASS", "API_KEY", "PASS", "GATEWAY_IAM_ROLE", "PASS", "UNKNOWN", "UNKNOWN"));
        check(tenant, "AGCF-AWS-048", "arn:aws:aoss:us-east-1:123456789012:collection/c", "DATA_STORE",
                "AWS_OPENSEARCH_SERVERLESS_COLLECTION", "vectorStorePublicNetworkAccess", true, Map.of());
    }

    private void values(Tenant tenant, String rule, String kind, String setting, Map<String, Object> expected) {
        UUID preview = previews.start(rule, new AiGridRulePreviewService.StartCommand("2.0.0", List.of(tenant.getId()),
                "values"), "platform-owner").id();
        try {
            expected.forEach((value, decision) -> {
                scanGateway(tenant, new ArtifactObservation("gateway-" + kind, "MCP_GATEWAY", kind, "subject", Map.of(setting, value)));
                assertEquals(decision, result(tenant, preview), rule + " " + value);
            });
            scanGateway(tenant, new ArtifactObservation("gateway-" + kind, "MCP_GATEWAY", kind, "subject", Map.of()));
            assertEquals("UNKNOWN", result(tenant, preview), rule + " missing");
        } finally {
            previews.end(preview, "platform-owner");
        }
    }

    private void scanGateway(Tenant tenant, ArtifactObservation artifact) {
        UUID connector = connectors.save(tenant, new AiSecurityAwsConnectorService.ConnectorConfigRequest("123456789012",
                "arn:aws:iam::123456789012:role/NoScanPilotReadOnly", null, List.of("us-east-1"), true)).id();
        UUID run = runs.start(tenant).getId();
        List<String> families = List.of("AWS_AGENTCORE_GATEWAYS", "AWS_AGENTCORE_GATEWAY_TARGETS");
        capabilities.registerRun(tenant, run, "AWS", connector, "123456789012", List.of("us-east-1"), families);
        ingest(tenant, connector, run, families.get(0), Instant.now(), List.of(artifact), List.of());
        ingest(tenant, connector, run, families.get(1), Instant.now(), List.of(), List.of());
        capabilities.finalizeRun(tenant, run);
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run, CHECKED));
    }

    @Test
    void personalDataGuardrailMattersOnlyWhenTheAgentReachesSensitiveData() {
        Tenant tenant = provision("Guardrail Rule Co", "guardrail-rule-co");
        UUID preview = previews.start("AGCF-AWS-013", new AiGridRulePreviewService.StartCommand("2.0.0",
                List.of(tenant.getId()), "guardrail"), "platform-owner").id();
        try {
            for (String[] expected : List.of(new String[] {"SCANNED_PII_FOUND", "FAIL"}, new String[] {"SCANNED_CLEAN", "NOT_APPLICABLE"},
                    new String[] {"NOT_SCANNED", "UNKNOWN"}, new String[] {"LOOKUP_FAILED", "UNKNOWN"})) {
                scanGuardrail(tenant, 0, expected[0]);
                assertEquals(expected[1], result(tenant, preview), expected[0]);
            }
            scanGuardrail(tenant, 2, "SCANNED_PII_FOUND");
            assertEquals("PASS", result(tenant, preview));
        } finally {
            previews.end(preview, "platform-owner");
        }
    }

    private void scanGuardrail(Tenant tenant, int filters, String pii) {
        UUID connector = connectors.save(tenant, new AiSecurityAwsConnectorService.ConnectorConfigRequest("123456789012",
                "arn:aws:iam::123456789012:role/NoScanPilotReadOnly", null, List.of("us-east-1"), true)).id();
        UUID run = runs.start(tenant).getId();
        capabilities.registerRun(tenant, run, "AWS", connector, "123456789012", List.of("us-east-1"), List.of("BEDROCK_GUARDRAILS"));
        String guardrail = "arn:aws:bedrock:us-east-1:123456789012:guardrail/g";
        String version = agentArn("one") + "/version/1";
        String source = KB + "/data-source/ds";
        ingest(tenant, connector, run, "BEDROCK_GUARDRAILS", Instant.now(), List.of(new ArtifactObservation(guardrail,
                "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL", "guardrail", Map.of("piiEntityCount", filters))), List.of());
        ingest(tenant, connector, run, "S3_EXPOSURE", Instant.now(), List.of(bucketArtifact(Map.of("storeType", "S3"), pii)), List.of());
        ingest(tenant, connector, run, "BEDROCK_AGENT_VERSIONS", Instant.now(), List.of(agent("one", "First agent"),
                new ArtifactObservation(version, "AI_AGENT_VERSION", "AWS_BEDROCK_AGENT_VERSION", "v1", Map.of()),
                new ArtifactObservation(KB, "KNOWLEDGE_BASE", "AWS_BEDROCK_KNOWLEDGE_BASE", "Rule KB", Map.of()),
                new ArtifactObservation(source, "DATA_SOURCE", "AWS_BEDROCK_DATA_SOURCE", "Rule source", Map.of())),
                List.of(new RelationshipObservation(version, agentArn("one"), "VERSION_OF", Map.of()),
                        new RelationshipObservation(version, guardrail, "USES_GUARDRAIL", Map.of()),
                        new RelationshipObservation(version, KB, "USES_KNOWLEDGE_BASE", Map.of()),
                        new RelationshipObservation(KB, source, "USES_DATA_SOURCE", Map.of()),
                        new RelationshipObservation(source, BUCKET, "BACKED_BY_DATA_STORE", Map.of())));
        capabilities.finalizeRun(tenant, run);
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run, CHECKED));
    }

    @Test
    void correctedRulesJudgeTheResourceTheScannerCreates() {
        Tenant tenant = provision("Corrected Rules Co", "corrected-rules-co");
        corrected(tenant, "AGCF-AWS-005", "IAM_GLOBAL", "SUPPORTING_RESOURCE", "AWS_IAM_ROLE", "iamWildcardActions",
                Map.of(), Map.of(true, "FAIL", false, "PASS"));
        corrected(tenant, "AGCF-AWS-006", "LAMBDA_URLS", "SUPPORTING_RESOURCE", "AWS_LAMBDA_FUNCTION", "functionUrlAuthType",
                Map.of(), Map.of("NONE", "FAIL", "AWS_IAM", "PASS", "ABSENT", "PASS", "NEW", "UNKNOWN"));
        corrected(tenant, "AGCF-AWS-008", "LAMBDA_URLS", "SUPPORTING_RESOURCE", "AWS_LAMBDA_FUNCTION", "lambdaArn",
                Map.of("approvedLambdaTargets", "arn:Good, arn:Other"), Map.of("arn:Good", "PASS", "arn:good", "FAIL", "", "UNKNOWN"));
        corrected(tenant, "AGCF-AWS-009", "BEDROCK_INVOCATION_LOGGING", "ACCOUNT_CONFIGURATION", "AWS_BEDROCK_INVOCATION_LOGGING",
                "invocationLoggingEnabled", Map.of(), Map.of(false, "FAIL", true, "PASS"));
        corrected(tenant, "AGCF-AWS-021", "BEDROCK_KNOWLEDGE_BASES", "DATA_SOURCE", "AWS_BEDROCK_DATA_SOURCE", "sourceType",
                Map.of("approvedSourceTypes", "S3"), Map.of("S3", "PASS", "WEB", "FAIL", "UNKNOWN", "UNKNOWN"));
        corrected(tenant, "AGCF-AWS-022", "BEDROCK_KNOWLEDGE_BASES", "DATA_SOURCE", "AWS_BEDROCK_DATA_SOURCE", "deletionPolicy",
                Map.of("approvedDeletionPolicies", "DELETE"), Map.of("DELETE", "PASS", "RETAIN", "FAIL"));
        corrected(tenant, "AGCF-AWS-034", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET",
                "configurationSubtype", Map.of("approvedMcpTargetSubtypes", "MCP", "approvedMcpServerHosts", "good.example"),
                Map.of("MCP", "PASS", "LAMBDA", "FAIL", "UNKNOWN", "UNKNOWN"));
        corrected(tenant, "AGCF-AWS-034", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_SERVER", "AWS_AGENTCORE_MCP_SERVER",
                "endpointHost", Map.of("approvedMcpTargetSubtypes", "MCP", "approvedMcpServerHosts", "good.example"),
                Map.of("good.example", "PASS", "bad.example", "FAIL"));
        corrected(tenant, "AGCF-AWS-035", "SAGEMAKER_DOMAINS", "OTHER_AI_ARTIFACT", "AWS_SAGEMAKER_DOMAIN", "vpcId",
                Map.of(), Map.of("", "FAIL", "vpc-1", "PASS"));
        corrected(tenant, "AGCF-AWS-037", "SAGEMAKER_COMPUTE", "OTHER_AI_ARTIFACT", "AWS_SAGEMAKER_NOTEBOOK_INSTANCE", "instanceType",
                Map.of("approvedComputeTypes", "ml.t3.medium"), Map.of("ml.t3.medium", "PASS", "ml.p5.48xlarge", "FAIL"));
    }

    private void corrected(Tenant tenant, String rule, String family, String type, String kind, String setting,
                           Map<String, Object> list, Map<Object, String> expected) {
        for (boolean configured : list.isEmpty() ? new boolean[] {true} : new boolean[] {true, false}) {
            UUID preview = previews.start(rule, new AiGridRulePreviewService.StartCommand("2.0.0", List.of(tenant.getId()),
                    "corrected", configured ? list : Map.of()), "platform-owner").id();
            try {
                expected.forEach((value, decision) -> {
                    scanFamily(tenant, family, new ArtifactObservation("one-" + kind, type, kind, "subject", Map.of(setting, value)));
                    assertEquals(configured ? decision : "UNKNOWN", resultOf(tenant, preview, kind), rule + " " + value);
                });
                if (!"AWS_AGENTCORE_MCP_SERVER".equals(kind)) {
                    scanFamily(tenant, family, new ArtifactObservation("one-" + kind, type, kind, "subject", Map.of()));
                    assertEquals("UNKNOWN", resultOf(tenant, preview, kind), rule + " missing");
                }
            } finally {
                previews.end(preview, "platform-owner");
            }
        }
    }

    private String resultOf(Tenant tenant, UUID preview, String kind) {
        String raw = tenantExecution.run(tenant, () -> jdbc.queryForObject("select r.decision from ai_grid_preview_results r"
                + " join ai_security_artifacts a on a.id=r.artifact_id where r.preview_id=:id and a.native_kind=:kind",
                Map.of("id", preview, "kind", kind), String.class));
        return "NO_DECISION".equals(raw) ? "UNKNOWN" : raw;
    }

    private void scanFamily(Tenant tenant, String family, ArtifactObservation artifact) {
        UUID connector = connectors.save(tenant, new AiSecurityAwsConnectorService.ConnectorConfigRequest("123456789012",
                "arn:aws:iam::123456789012:role/NoScanPilotReadOnly", null, List.of("us-east-1"), true)).id();
        UUID run = runs.start(tenant).getId();
        capabilities.registerRun(tenant, run, "AWS", connector, "123456789012", List.of("us-east-1"), List.of(family));
        ingest(tenant, connector, run, family, Instant.now(), List.of(artifact), List.of());
        capabilities.finalizeRun(tenant, run);
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run, CHECKED));
    }

    @Test
    void healthProblemsAreShownAsHealthAndOldFindingsCloseWithHistory() {
        Tenant tenant = provision("Health View Co", "health-view-co");
        ArtifactObservation failed = new ArtifactObservation(KB, "KNOWLEDGE_BASE", "AWS_BEDROCK_KNOWLEDGE_BASE", "Broken KB",
                Map.of("status", "FAILED"));
        UUID artifact = tenantExecution.run(tenant, () -> {
            scanFamily(tenant, "BEDROCK_KNOWLEDGE_BASES", failed);
            return jdbc.queryForObject("select id from ai_security_artifacts where provider_resource_id=:id", Map.of("id", KB), UUID.class);
        });
        // A finding opened before the move.
        UUID finding = UUID.randomUUID();
        UUID resolved = UUID.randomUUID();
        seedFinding(tenant, finding, "OPEN", artifact);
        seedFinding(tenant, resolved, "RESOLVED", artifact);

        scanFamily(tenant, "BEDROCK_KNOWLEDGE_BASES", failed);

        assertEquals("AUTO_CLOSED", findingStatus(tenant, finding));
        assertEquals("RESOLVED", findingStatus(tenant, resolved), "Closed history must not change");
        var problems = healthChecks.problems(tenant);
        assertEquals(List.of("AGCF-AWS-018"), problems.stream().map(problem -> problem.policyId()).toList());
        assertEquals("Broken KB", problems.get(0).resourceName());

        scanFamily(tenant, "BEDROCK_KNOWLEDGE_BASES", new ArtifactObservation(KB, "KNOWLEDGE_BASE", "AWS_BEDROCK_KNOWLEDGE_BASE",
                "Broken KB", Map.of("status", "ACTIVE")));
        assertEquals(List.of(), healthChecks.problems(tenant));
    }

    private void seedFinding(Tenant tenant, UUID id, String status, UUID artifact) {
        tenantExecution.run(tenant, () -> jdbc.update("""
                insert into findings (id, display_id, tenant_id, finding_kind, fingerprint, workflow_class, policy_id, policy_version, status,
                    decision_state, creation_source, matched_by, confidence_score, risk_score, severity_override,
                    first_observed_at, last_observed_at, created_at, updated_at)
                values (:id, :display, :tenant, 'AI_POSTURE', :fingerprint, 'POSTURE_FINDING', 'AGCF-AWS-018', '1.0.0', :status,
                    'AFFECTED', 'AI_SECURITY', 'ai-grid-policy', 1, 8, 'HIGH', now(), now(), now(), now())
                """, Map.of("id", id, "tenant", tenant.getId(), "display", "H-" + id.toString().substring(0, 8),
                "fingerprint", "health-" + id, "status", status)));
    }

    private String findingStatus(Tenant tenant, UUID id) {
        return tenantExecution.run(tenant, () -> jdbc.queryForObject("select status from findings where id=:id", Map.of("id", id), String.class));
    }

    private void check(Tenant tenant, String rule, String id, String type, String kind, String setting, boolean bad,
                       Map<String, Object> base) {
        UUID preview = previews.start(rule, new AiGridRulePreviewService.StartCommand("2.0.0", List.of(tenant.getId()),
                "check"), "platform-owner").id();
        try {
            Map<String, Object> failing = new java.util.HashMap<>(base);
            failing.put(setting, bad);
            Map<String, Object> passing = new java.util.HashMap<>(base);
            passing.put(setting, !bad);
            scanOne(tenant, new ArtifactObservation(id, type, kind, "subject", failing), Instant.now());
            assertEquals("FAIL", result(tenant, preview), rule);
            scanOne(tenant, new ArtifactObservation(id, type, kind, "subject", passing), Instant.now());
            assertEquals("PASS", result(tenant, preview), rule);
            scanOne(tenant, new ArtifactObservation(id, type, kind, "subject", base), Instant.now());
            assertEquals("UNKNOWN", result(tenant, preview), rule + " missing");
            scanOne(tenant, new ArtifactObservation(id, type, kind, "subject", passing), Instant.now().minusSeconds(172_800));
            assertEquals("UNKNOWN", result(tenant, preview), rule + " old");
            if (base.isEmpty()) return;
            Map<String, Object> denied = new java.util.HashMap<>(failing);
            denied.put("iamEvidenceAvailable", false);
            scanOne(tenant, new ArtifactObservation(id, type, kind, "subject", denied), Instant.now());
            assertEquals("UNKNOWN", result(tenant, preview), rule + " denied");
            // A role no AgentCore or SageMaker resource uses is outside these rules.
            scanOne(tenant, new ArtifactObservation(id, type, kind, "subject", Map.of("iamEvidenceAvailable", true)), Instant.now());
            assertEquals("NOT_APPLICABLE", result(tenant, preview), rule + " classic");
        } finally {
            previews.end(preview, "platform-owner");
        }
    }

    private void scanOne(Tenant tenant, ArtifactObservation artifact, Instant observedAt) {
        UUID connector = connectors.save(tenant, new AiSecurityAwsConnectorService.ConnectorConfigRequest("123456789012",
                "arn:aws:iam::123456789012:role/NoScanPilotReadOnly", null, List.of("us-east-1"), true)).id();
        UUID run = runs.start(tenant).getId();
        boolean vector = "AWS_OPENSEARCH_SERVERLESS_COLLECTION".equals(artifact.nativeKind());
        String family = vector ? "AWS_VECTOR_STORES" : "SAGEMAKER_COMPUTE";
        capabilities.registerRun(tenant, run, "AWS", connector, "123456789012", List.of("us-east-1"), List.of(family));
        ingest(tenant, connector, run, family, observedAt, List.of(artifact), List.of());
        capabilities.finalizeRun(tenant, run);
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run, CHECKED));
    }

    private void release(Tenant tenant, String... rules) {
        TenantContext.runAsPlatform(() -> {
            jdbc.update("update platform.ai_grid_policy_distribution set available=true, rollout_stage='DEV', canary_tenant_ids_json=cast(:tenants as jsonb),"
                    + " default_selection='REQUIRED', pinned_version='2.0.0', approved_package_digest=null,"
                    + " release_decision_id=null where policy_id in (:ids)",
                    Map.of("ids", List.of(rules), "tenants", "[\"" + tenant.getId() + "\"]"));
            return null;
        });
    }

    private static Map<String, Object> bucket(boolean open, boolean blockIncomplete, List<String> accounts, boolean complete) {
        return Map.of("storeType", "S3", "effectivePublicAccess", open, "s3EffectiveBlockPublicAccessIncomplete", blockIncomplete,
                "externalAccountIds", accounts, "externalAccountsComplete", complete);
    }

    private void scan(Tenant tenant, Map<String, Object> settings, String pii, boolean macie) {
        scan(tenant, settings, pii, macie, Instant.now());
    }

    private void scan(Tenant tenant, Map<String, Object> settings, String pii, boolean macie, Instant observedAt) {
        UUID connector = connectors.save(tenant, new AiSecurityAwsConnectorService.ConnectorConfigRequest("123456789012",
                "arn:aws:iam::123456789012:role/NoScanPilotReadOnly", null, List.of("us-east-1"), true)).id();
        UUID run = runs.start(tenant).getId();
        List<String> families = new ArrayList<>(List.of("BEDROCK_AGENTS", "BEDROCK_KNOWLEDGE_BASES",
                "BEDROCK_DATA_SOURCES", "S3_EXPOSURE", "BEDROCK_DATA_STORES"));
        if (macie) families.add("AWS_MACIE_PII");
        // Without Macie the last run's Macie status must not stand in for this one.
        else tenantExecution.run(tenant, () -> jdbc.update(
                "delete from ai_grid_capability_observations where capability_id='MACIE_CLASSIFICATION'", Map.of()));
        capabilities.registerRun(tenant, run, "AWS", connector, "123456789012", List.of("us-east-1"), families);
        String source = KB + "/data-source/ds";
        ingest(tenant, connector, run, "BEDROCK_AGENTS", observedAt, List.of(agent("one", "First agent"), agent("two", "Second agent")), List.of());
        ingest(tenant, connector, run, "BEDROCK_KNOWLEDGE_BASES", observedAt, List.of(new ArtifactObservation(KB, "KNOWLEDGE_BASE",
                "AWS_BEDROCK_KNOWLEDGE_BASE", "Rule KB", Map.of("s3Public", settings.getOrDefault("effectivePublicAccess", false)))),
                List.of(new RelationshipObservation(agentArn("one"), KB, "USES_KNOWLEDGE_BASE", Map.of()),
                        new RelationshipObservation(agentArn("two"), KB, "USES_KNOWLEDGE_BASE", Map.of())));
        ingest(tenant, connector, run, "BEDROCK_DATA_SOURCES", observedAt, List.of(new ArtifactObservation(source, "DATA_SOURCE",
                "AWS_BEDROCK_DATA_SOURCE", "Rule source", Map.of())),
                List.of(new RelationshipObservation(KB, source, "USES_DATA_SOURCE", Map.of())));
        ingest(tenant, connector, run, "S3_EXPOSURE", observedAt, List.of(bucketArtifact(settings, pii)), List.of());
        ingest(tenant, connector, run, "BEDROCK_DATA_STORES", observedAt, List.of(bucketArtifact(Map.of(), pii)),
                List.of(new RelationshipObservation(source, BUCKET, "BACKED_BY_DATA_STORE", Map.of())));
        if (macie) ingest(tenant, connector, run, "AWS_MACIE_PII", observedAt, List.of(), List.of());
        capabilities.finalizeRun(tenant, run);
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run, CHECKED));
    }

    private static ArtifactObservation bucketArtifact(Map<String, Object> settings, String pii) {
        return new ArtifactObservation(BUCKET, "DATA_STORE", "AWS_S3_BUCKET", "rule-bucket", settings, pii, "AWS_MACIE", List.of(), 0, null);
    }

    private static String agentArn(String id) {
        return "arn:aws:bedrock:us-east-1:123456789012:agent/" + id;
    }

    private static ArtifactObservation agent(String id, String name) {
        return new ArtifactObservation(agentArn(id), "AI_AGENT", "AWS_BEDROCK_AGENT", name, Map.of());
    }

    private void ingest(Tenant tenant, UUID connector, UUID run, String family, Instant observedAt,
                        List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships) {
        String scope = "AWS:123456789012:us-east-1:" + family;
        observations.ingest(tenant, new ObservationEnvelopeV1(AiSecurityObservationService.CONTRACT_VERSION, run, connector,
                tenant.getId(), "AWS", "123456789012", "us-east-1", family, scope, 0, 1, run + ":" + scope + ":0",
                family + run, observedAt, ScopeStatus.COMPLETE, artifacts, relationships, List.of()));
    }

    private void assertResults(Tenant tenant, Map<String, UUID> ids, String... expected) {
        assertEquals(List.of(expected), ids.values().stream().map(id -> result(tenant, id)).toList());
    }

    private String result(Tenant tenant, UUID previewId) {
        return tenantExecution.run(tenant, () -> jdbc.queryForObject(
                "select decision||'|'||reason_code from ai_grid_preview_results where preview_id=:id", Map.of("id", previewId),
                (rs, row) -> rs.getString(1).startsWith("NOT_APPLICABLE|REPORTED_BY_") ? "SKIP"
                        : rs.getString(1).startsWith("NO_DECISION|") ? "UNKNOWN" : rs.getString(1).split("\\|")[0]));
    }

    private List<String> findings(Tenant tenant, String policyId) {
        return tenantExecution.run(tenant, () -> jdbc.queryForList("""
                select f.status||':'||a.native_kind from findings f join finding_subjects s on s.finding_id=f.id
                  join ai_security_artifacts a on a.id=s.subject_id where f.policy_id=:id order by 1
                """, Map.of("id", policyId), String.class));
    }

    private String closedReason(Tenant tenant, String policyId, String kind) {
        return tenantExecution.run(tenant, () -> jdbc.queryForObject("""
                select f.closed_reason from findings f join finding_subjects s on s.finding_id=f.id
                  join ai_security_artifacts a on a.id=s.subject_id where f.policy_id=:id and a.native_kind=:kind
                """, Map.of("id", policyId, "kind", kind), String.class));
    }

    private Tenant provision(String name, String slug) {
        Tenant tenant = tenants.createTenant(name, slug, "pilot", null);
        migrations.provisionNewTenant(tenant);
        return tenant;
    }
}
