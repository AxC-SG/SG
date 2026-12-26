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
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** Previews the paused rules and runs the live S3 rules. One problem must make one finding, and unread data must never pass. */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class AiGridProvenRulesPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_grid_s3_rules");
    private static final String BUCKET = "arn:aws:s3:::rule-bucket";
    private static final String KB = "arn:aws:bedrock:us-east-1:123456789012:knowledge-base/kb";
    /** Only these rules are run, so the test stays quick. */
    private static final java.util.Set<String> CHECKED = java.util.Set.of("AGCF-AGT-001", "AGCF-AGT-003", "AGCF-AGT-004", "AGCF-AGT-007", "AGCF-MCP-002",
            "AGCF-AGT-011", "AGCF-AGT-012", "AGCF-AGT-013",
            "AGCF-DAT-002", "AGCF-DAT-004", "AGCF-DAT-005", "AGCF-DAT-006", "AGCF-DAT-007", "AGCF-DAT-008", "AGCF-DAT-009",
            "AGCF-DAT-010", "AGCF-GRD-010", "AGCF-MDL-004", "AGCF-SVC-001", "AGCF-SVC-008", "AGCF-SVC-009", "AGCF-SVC-010",
            "AGCF-DAT-013", "AGCF-DAT-014", "AGCF-DAT-015", "AGCF-MDL-005");
    /** In the order the results are checked. DAT-002 and DAT-004 are live; the others are previewed. */
    private static final List<String> RULES = List.of("AGCF-DAT-002", "AGCF-DAT-005", "AGCF-DAT-004",
            "AGCF-DAT-006", "AGCF-DAT-009");
    private static final java.util.Set<String> LIVE = java.util.Set.of("AGCF-DAT-002", "AGCF-DAT-004");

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
        Map<String, UUID> ids = new java.util.LinkedHashMap<>();
        for (String rule : RULES) {
            if (LIVE.contains(rule)) continue;
            Map<String, Object> settings = "AGCF-DAT-009".equals(rule)
                    ? Map.of("approvedAccounts", "444455556666, 777788889999") : Map.of();
            ids.put(rule, previews.start(rule, new AiGridRulePreviewService.StartCommand("1.0.0",
                    List.of(tenant.getId()), "s3 rules", settings), "platform-owner").id());
        }
        try {
            // Order: DAT-002 (public), DAT-005 (not checked), DAT-004 (public and sensitive), DAT-006 (not blocked),
            // DAT-009 (unapproved account). "SKIP" means another rule reports the problem.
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
            assertEquals("UNKNOWN", result(tenant, ids.get("AGCF-DAT-005")));

            // Old evidence must not pass.
            scan(tenant, bucket(false, false, List.of(), true), "SCANNED_CLEAN", true, Instant.now().minusSeconds(172_800));
            assertTrue(RULES.stream().noneMatch(rule -> "PASS".equals(answer(tenant, ids, rule))));

            // A preview never opens a finding.
            tenantExecution.run(tenant, () -> assertEquals(0, jdbc.queryForObject(
                    "select count(*) from findings where policy_id in ('AGCF-DAT-005','AGCF-DAT-006','AGCF-DAT-009')",
                    Map.of(), Integer.class)));
        } finally {
            ids.values().forEach(id -> previews.end(id, "platform-owner"));
        }
    }

    @Test
    void anApprovedAccountListIsRequired() {
        Tenant tenant = provision("S3 No List Co", "s3-no-list-co");
        UUID id = previews.start("AGCF-DAT-009", new AiGridRulePreviewService.StartCommand("1.0.0",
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
        assertEquals(List.of("OPEN:AWS_S3_BUCKET"), findings(tenant, "AGCF-DAT-002"));

        List<Map<String, Object>> saved = TenantContext.runAsPlatform(() -> jdbc.queryForList(
                "select policy_id,row_to_json(d)::text saved from platform.ai_grid_policy_distribution d"
                        + " where policy_id in ('AGCF-DAT-006')", Map.of()));
        try {
            // The paused "does not block public access" rule runs too, and leaves the public bucket to DAT-002.
            release(tenant, "AGCF-DAT-006");
            scan(tenant, open, "SCANNED_CLEAN", true);
            assertEquals(List.of("OPEN:AWS_S3_BUCKET"), findings(tenant, "AGCF-DAT-002"));
            assertEquals(List.of(), findings(tenant, "AGCF-DAT-006"));
            String evidence = tenantExecution.run(tenant, () -> jdbc.queryForObject(
                    "select evidence::text from findings where policy_id='AGCF-DAT-002' and status='OPEN'", Map.of(), String.class));
            assertTrue(evidence.contains("First agent") && evidence.contains("Second agent"), evidence);

            // Sensitive data is confirmed: DAT-004 takes over and DAT-002 is closed as a duplicate, not as fixed.
            scan(tenant, open, "SCANNED_PII_FOUND", true);
            assertEquals(List.of("OPEN:AWS_S3_BUCKET"), findings(tenant, "AGCF-DAT-004"));
            assertEquals(List.of("AUTO_CLOSED:AWS_S3_BUCKET"), findings(tenant, "AGCF-DAT-002"));
            assertEquals("AUTO_DUPLICATE", closedReason(tenant, "AGCF-DAT-002", "AWS_S3_BUCKET"));

            // The tenant turns DAT-004 off, so DAT-002 must report the public bucket again.
            tenantExecution.run(tenant, () -> jdbc.update("""
                    insert into ai_grid_policy_selections (tenant_id,policy_id,selection,configuration_source,updated_by)
                    values (:tenant,'AGCF-DAT-004','DISABLED','TENANT_OVERRIDE','test')
                    on conflict (policy_id) do update set selection='DISABLED', configuration_source='TENANT_OVERRIDE'
                    """, Map.of("tenant", tenant.getId())));
            scan(tenant, open, "SCANNED_PII_FOUND", true);
            assertTrue(findings(tenant, "AGCF-DAT-002").contains("OPEN:AWS_S3_BUCKET"));
            assertEquals(List.of("AUTO_CLOSED:AWS_S3_BUCKET"), findings(tenant, "AGCF-DAT-004"));

            // The bucket is fixed.
            scan(tenant, bucket(false, false, List.of(), true), "SCANNED_PII_FOUND", true);
            assertTrue(findings(tenant, "AGCF-DAT-002").contains("RESOLVED:AWS_S3_BUCKET"));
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
        check(tenant, "AGCF-AGT-012", role, "SUPPORTING_RESOURCE", "AWS_IAM_ROLE", "crossAccountSensitiveAccess", true,
                Map.of("aiRuntimeRole", true, "iamEvidenceAvailable", true));
        check(tenant, "AGCF-AGT-013", role, "SUPPORTING_RESOURCE", "AWS_IAM_ROLE", "unapprovedPrivilegedRoleAccess", true,
                Map.of("aiRuntimeRole", true, "iamEvidenceAvailable", true));
        check(tenant, "AGCF-MDL-004", model, "AI_MODEL", "AWS_SAGEMAKER_MODEL", "sagemakerNetworkIsolationEnabled", false, Map.of());
        check(tenant, "AGCF-SVC-010", notebook, "AI_COMPONENT", "AWS_SAGEMAKER_NOTEBOOK_INSTANCE", "sagemakerRootAccessEnabled", true, Map.of());
    }

    @Test
    void gatewayAndVectorStoreRulesNeverGuess() {
        Tenant tenant = provision("Gateway Rules Co", "gateway-rules-co");
        // The gateway login rules are now AGCF-MCP-001 and AGCF-AGT-001 (platform V41); their values are checked in
        // AiGridCorrectedRulesPostgresIntegrationTest.
        check(tenant, "AGCF-DAT-010", "arn:aws:aoss:us-east-1:123456789012:collection/c", "DATA_STORE",
                "AWS_OPENSEARCH_SERVERLESS_COLLECTION", "vectorStorePublicNetworkAccess", true, Map.of());
    }

    /** Platform V43 hardening rules: fail, pass, setting not read, old, and a permission the customer has not granted. */
    @Test
    void hardeningRulesJudgeOnlyWhatWasRead() {
        Tenant tenant = provision("Hardening Rules Co", "hardening-rules-co");
        String collection = "arn:aws:aoss:us-east-1:123456789012:collection/c";
        hardening(tenant, "AGCF-DAT-013", BUCKET, "DATA_STORE", "AWS_S3_BUCKET", "S3_EXPOSURE", List.of(), "s3TlsEnforced");
        hardening(tenant, "AGCF-DAT-014", BUCKET, "DATA_STORE", "AWS_S3_BUCKET", "S3_EXPOSURE", List.of("S3_ENCRYPTION"),
                "s3CustomerManagedKeyConfigured");
        hardening(tenant, "AGCF-DAT-014", collection, "DATA_STORE", "AWS_OPENSEARCH_SERVERLESS_COLLECTION", "AWS_VECTOR_STORES",
                List.of(), "vectorStoreEncryptionConfigured");
        hardening(tenant, "AGCF-DAT-015", collection, "DATA_STORE", "AWS_OPENSEARCH_SERVERLESS_COLLECTION", "AWS_VECTOR_STORES",
                List.of("AWS_VECTOR_STORE_ACCESS"), "vectorStorePrincipalBoundaryConfigured");
        hardening(tenant, "AGCF-MDL-005", "arn:aws:sagemaker:us-east-1:123456789012:domain/d", "OTHER_AI_ARTIFACT",
                "AWS_SAGEMAKER_DOMAIN", "SAGEMAKER_DOMAINS", List.of(), "sagemakerStorageCustomerManagedKey");
        hardening(tenant, "AGCF-MDL-005", "arn:aws:sagemaker:us-east-1:123456789012:notebook-instance/n", "OTHER_AI_ARTIFACT",
                "AWS_SAGEMAKER_NOTEBOOK_INSTANCE", "SAGEMAKER_COMPUTE", List.of(), "sagemakerStorageCustomerManagedKey");
        hardening(tenant, "AGCF-MDL-005", "arn:aws:sagemaker:us-east-1:123456789012:endpoint-config/e", "OTHER_AI_ARTIFACT",
                "AWS_SAGEMAKER_ENDPOINT_CONFIGURATION", "SAGEMAKER_ENDPOINT_CONFIGURATIONS", List.of(), "sagemakerStorageCustomerManagedKey");
    }

    private void hardening(Tenant tenant, String rule, String id, String type, String kind, String family,
                           List<String> permissionScopes, String setting) {
        UUID preview = previews.start(rule, new AiGridRulePreviewService.StartCommand("1.0.0", List.of(tenant.getId()),
                "hardening"), "platform-owner").id();
        String name = rule + " " + kind;
        try {
            ArtifactObservation bad = new ArtifactObservation(id, type, kind, "subject", Map.of(setting, false));
            ArtifactObservation good = new ArtifactObservation(id, type, kind, "subject", Map.of(setting, true));
            ArtifactObservation unread = new ArtifactObservation(id, type, kind, "subject", Map.of());
            scanWith(tenant, family, bad, permissionScopes, ScopeStatus.COMPLETE, Instant.now());
            assertEquals("FAIL", resultOf(tenant, preview, kind), name);
            scanWith(tenant, family, good, permissionScopes, ScopeStatus.COMPLETE, Instant.now());
            assertEquals("PASS", resultOf(tenant, preview, kind), name);
            scanWith(tenant, family, unread, permissionScopes, ScopeStatus.COMPLETE, Instant.now());
            assertEquals("UNKNOWN", resultOf(tenant, preview, kind), name + " not read");
            scanWith(tenant, family, good, permissionScopes, ScopeStatus.COMPLETE, Instant.now().minusSeconds(172_800));
            assertEquals("UNKNOWN", resultOf(tenant, preview, kind), name + " old");
            if (permissionScopes.isEmpty()) return;
            // The customer has not granted the extra permission: not assessed, whatever the stored setting says.
            for (ArtifactObservation artifact : List.of(bad, good)) {
                scanWith(tenant, family, artifact, permissionScopes, ScopeStatus.UNAUTHORIZED, Instant.now());
                assertEquals("NO_DECISION|CAPABILITY_UNAVAILABLE", rawResult(tenant, preview, kind), name + " permission needed");
            }
        } finally {
            previews.end(preview, "platform-owner");
        }
    }

    @Test
    void aMissingEncryptionPermissionIsNotAssessedAndNeverClosesAFinding() {
        Tenant tenant = provision("Encryption Permission Co", "encryption-permission-co");
        List<Map<String, Object>> saved = TenantContext.runAsPlatform(() -> jdbc.queryForList(
                "select policy_id,row_to_json(d)::text saved from platform.ai_grid_policy_distribution d"
                        + " where policy_id in ('AGCF-DAT-014')", Map.of()));
        try {
            release(tenant, "AGCF-DAT-014");
            ArtifactObservation providerKey = new ArtifactObservation(BUCKET, "DATA_STORE", "AWS_S3_BUCKET", "rule-bucket",
                    Map.of("s3CustomerManagedKeyConfigured", false));
            ArtifactObservation ownKey = new ArtifactObservation(BUCKET, "DATA_STORE", "AWS_S3_BUCKET", "rule-bucket",
                    Map.of("s3CustomerManagedKeyConfigured", true));
            List<String> encryption = List.of("S3_ENCRYPTION");
            scanWith(tenant, "S3_EXPOSURE", providerKey, encryption, ScopeStatus.COMPLETE, Instant.now());
            assertEquals(List.of("OPEN:AWS_S3_BUCKET"), findings(tenant, "AGCF-DAT-014"));

            // The permission is withdrawn. The collector leaves the unread setting out (AwsS3ExposureReader) and reports
            // the scope as UNAUTHORIZED: nothing is decided and the finding stays open.
            ArtifactObservation unread = new ArtifactObservation(BUCKET, "DATA_STORE", "AWS_S3_BUCKET", "rule-bucket", Map.of());
            scanWith(tenant, "S3_EXPOSURE", unread, encryption, ScopeStatus.UNAUTHORIZED, Instant.now());
            String latest = liveResult(tenant, "AGCF-DAT-014");
            assertEquals("NO_DECISION|CAPABILITY_UNAVAILABLE", latest);
            String[] parts = latest.split("\\|");
            assertEquals("NOT_ASSESSED", com.prototype.vulnwatch.aisecurity.service.AiGridFindingService.AssessmentResult
                    .deriveAssessmentState(parts[0], parts[1]));
            assertEquals(List.of("OPEN:AWS_S3_BUCKET"), findings(tenant, "AGCF-DAT-014"), "A missing permission must not close it");
            String action = tenantExecution.run(tenant, () -> jdbc.queryForObject(
                    "select required_action from ai_grid_coverage_gaps where policy_id='AGCF-DAT-014' and status='OPEN'",
                    Map.of(), String.class));
            assertTrue(action.contains("s3:GetEncryptionConfiguration"), action);

            // Granted again: the fix is confirmed.
            scanWith(tenant, "S3_EXPOSURE", ownKey, encryption, ScopeStatus.COMPLETE, Instant.now());
            assertEquals("PASS", liveResult(tenant, "AGCF-DAT-014").split("\\|")[0]);
            assertEquals(List.of("RESOLVED:AWS_S3_BUCKET"), findings(tenant, "AGCF-DAT-014"));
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

    /** Scans one resource in its family, with the permission scopes the rule also needs reported as {@code permission}. */
    private void scanWith(Tenant tenant, String family, ArtifactObservation artifact, List<String> permissionScopes,
                          ScopeStatus permission, Instant observedAt) {
        UUID connector = connectors.save(tenant, new AiSecurityAwsConnectorService.ConnectorConfigRequest("123456789012",
                "arn:aws:iam::123456789012:role/NoScanPilotReadOnly", null, List.of("us-east-1"), true)).id();
        UUID run = runs.start(tenant).getId();
        List<String> families = new ArrayList<>(List.of(family));
        families.addAll(permissionScopes);
        capabilities.registerRun(tenant, run, "AWS", connector, "123456789012", List.of("us-east-1"), families);
        ingest(tenant, connector, run, family, "us-east-1", observedAt, List.of(artifact), List.of());
        for (String scope : permissionScopes) {
            ingest(tenant, connector, run, scope, "us-east-1", observedAt, List.of(), List.of(), permission);
        }
        capabilities.finalizeRun(tenant, run);
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run, CHECKED));
    }

    private String rawResult(Tenant tenant, UUID preview, String kind) {
        return tenantExecution.run(tenant, () -> jdbc.queryForObject("select r.decision||'|'||r.reason_code from ai_grid_preview_results r"
                + " join ai_security_artifacts a on a.id=r.artifact_id where r.preview_id=:id and a.native_kind=:kind",
                Map.of("id", preview, "kind", kind), String.class));
    }

    private String liveResult(Tenant tenant, String rule) {
        return tenantExecution.run(tenant, () -> jdbc.queryForObject("""
                select r.decision||'|'||r.reason_code from ai_grid_assessments r
                 where r.policy_id=:rule order by r.evaluated_at desc, r.evaluation_as_of desc limit 1
                """, Map.of("rule", rule), String.class));
    }

    @Test
    void personalDataGuardrailMattersOnlyWhenTheAgentReachesSensitiveData() {
        Tenant tenant = provision("Guardrail Rule Co", "guardrail-rule-co");
        UUID preview = previews.start("AGCF-GRD-010", new AiGridRulePreviewService.StartCommand("1.0.0",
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

    /** Platform V53 previews: the same questions asked of AgentCore harnesses, their MCP servers and runtimes. */
    @Test
    void agentCoreRulesJudgeOnlyWhatWasRead() {
        Tenant tenant = provision("AgentCore Rules Co", "agentcore-rules-co");
        String family = "AWS_AGENTCORE_HARNESSES";
        String harness = "AWS_AGENTCORE_HARNESS";
        String server = "AWS_AGENTCORE_HARNESS_MCP_SERVER";
        corrected(tenant, "AGCF-AGT-001@2.0.0", family, "MCP_SERVER", server, "outboundAuthType", Map.of(),
                Map.of("NONE", "FAIL", "AWS_IAM", "PASS", "API_KEY", "PASS", "UNKNOWN", "UNKNOWN"));
        corrected(tenant, "AGCF-AGT-003@2.1.0", family, "AI_AGENT", harness, "guardrailAttached", Map.of(),
                Map.of(false, "FAIL", true, "PASS"));
        corrected(tenant, "AGCF-AGT-004@2.1.0", family, "AI_AGENT", harness, "foundationModel",
                Map.of("approvedAgentModels", "good.model"), Map.of("good.model", "PASS", "bad.model", "FAIL", "", "UNKNOWN"));
        corrected(tenant, "AGCF-AGT-007@2.0.0", family, "AI_AGENT", harness, "codeExecutionEnabled", Map.of(),
                Map.of(true, "FAIL", false, "PASS"));
        corrected(tenant, "AGCF-MCP-002@2.1.0", family, "MCP_SERVER", server, "endpointHost",
                Map.of("approvedMcpTargetSubtypes", "MCP_SERVER", "approvedMcpServerHosts", "good.example"),
                Map.of("good.example", "PASS", "bad.example", "FAIL"));
        corrected(tenant, "AGCF-SVC-001@2.1.0", family, "AI_AGENT", harness, "status", Map.of(),
                Map.of("CREATE_FAILED", "FAIL", "READY", "PASS", "NEW_STATE", "UNKNOWN"));
        corrected(tenant, "AGCF-SVC-001@2.1.0", "AWS_AGENTCORE_RUNTIMES", "AI_COMPONENT", "AWS_AGENTCORE_RUNTIME", "status",
                Map.of(), Map.of("UPDATE_FAILED", "FAIL", "READY", "PASS", "NEW_STATE", "UNKNOWN"));
    }

    @Test
    void correctedRulesJudgeTheResourceTheScannerCreates() {
        Tenant tenant = provision("Corrected Rules Co", "corrected-rules-co");
        // The live rules these once duplicated (AGT-002, AGT-005, SVC-003, MCP-002) are checked in
        // AiGridCorrectedRulesPostgresIntegrationTest.
        // 2.0.0 previews of live rules: the merged AWS checks.
        corrected(tenant, "AGCF-AGT-003@2.0.0", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "guardrailAttached",
                Map.of(), Map.of(false, "FAIL", true, "PASS"));
        corrected(tenant, "AGCF-AGT-004@2.0.0", "BEDROCK_AGENTS", "AI_AGENT", "AWS_BEDROCK_AGENT", "foundationModel",
                Map.of("approvedAgentModels", "good.model"), Map.of("good.model", "PASS", "bad.model", "FAIL", "", "UNKNOWN"));
        corrected(tenant, "AGCF-MCP-002@2.0.0", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET",
                "configurationSubtype", Map.of("approvedMcpTargetSubtypes", "MCP", "approvedMcpServerHosts", "good.example"),
                Map.of("MCP", "PASS", "LAMBDA", "FAIL", "UNKNOWN", "UNKNOWN"));
        corrected(tenant, "AGCF-MCP-002@2.0.0", "AWS_AGENTCORE_GATEWAY_TARGETS", "MCP_SERVER", "AWS_AGENTCORE_MCP_SERVER",
                "endpointHost", Map.of("approvedMcpTargetSubtypes", "MCP", "approvedMcpServerHosts", "good.example"),
                Map.of("good.example", "PASS", "bad.example", "FAIL"));
        corrected(tenant, "AGCF-AGT-011", "LAMBDA_URLS", "SUPPORTING_RESOURCE", "AWS_LAMBDA_FUNCTION", "lambdaArn",
                Map.of("approvedLambdaTargets", "arn:Good, arn:Other"), Map.of("arn:Good", "PASS", "arn:good", "FAIL", "", "UNKNOWN"));
        corrected(tenant, "AGCF-DAT-007", "BEDROCK_KNOWLEDGE_BASES", "DATA_SOURCE", "AWS_BEDROCK_DATA_SOURCE", "sourceType",
                Map.of("approvedSourceTypes", "S3"), Map.of("S3", "PASS", "WEB", "FAIL", "UNKNOWN", "UNKNOWN"));
        corrected(tenant, "AGCF-DAT-008", "BEDROCK_KNOWLEDGE_BASES", "DATA_SOURCE", "AWS_BEDROCK_DATA_SOURCE", "deletionPolicy",
                Map.of("approvedDeletionPolicies", "DELETE"), Map.of("DELETE", "PASS", "RETAIN", "FAIL"));
        corrected(tenant, "AGCF-SVC-009", "SAGEMAKER_DOMAINS", "OTHER_AI_ARTIFACT", "AWS_SAGEMAKER_DOMAIN", "vpcId",
                Map.of(), Map.of("", "FAIL", "vpc-1", "PASS"));
        corrected(tenant, "AGCF-SVC-008", "SAGEMAKER_COMPUTE", "OTHER_AI_ARTIFACT", "AWS_SAGEMAKER_NOTEBOOK_INSTANCE", "instanceType",
                Map.of("approvedComputeTypes", "ml.t3.medium"), Map.of("ml.t3.medium", "PASS", "ml.p5.48xlarge", "FAIL"));
    }

    private void corrected(Tenant tenant, String rule, String family, String type, String kind, String setting,
                           Map<String, Object> list, Map<Object, String> expected) {
        for (boolean configured : list.isEmpty() ? new boolean[] {true} : new boolean[] {true, false}) {
            String[] id = (rule.contains("@") ? rule : rule + "@1.0.0").split("@");
            UUID preview = previews.start(id[0], new AiGridRulePreviewService.StartCommand(id[1], List.of(tenant.getId()),
                    "corrected", configured ? list : Map.of()), "platform-owner").id();
            try {
                expected.forEach((value, decision) -> {
                    scanFamily(tenant, family, new ArtifactObservation("one-" + kind, type, kind, "subject", Map.of(setting, value)));
                    assertEquals(configured ? decision : "UNKNOWN", resultOf(tenant, preview, kind), rule + " " + value);
                });
                scanFamily(tenant, family, new ArtifactObservation("one-" + kind, type, kind, "subject", Map.of()));
                assertEquals("UNKNOWN", resultOf(tenant, preview, kind), rule + " missing");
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
        assertEquals(List.of("AGCF-SVC-001"), problems.stream().map(problem -> problem.policyId()).toList());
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
                values (:id, :display, :tenant, 'AI_POSTURE', :fingerprint, 'POSTURE_FINDING', 'AGCF-SVC-001', '1.0.0', :status,
                    'AFFECTED', 'AI_SECURITY', 'ai-grid-policy', 1, 8, 'HIGH', now(), now(), now(), now())
                """, Map.of("id", id, "tenant", tenant.getId(), "display", "H-" + id.toString().substring(0, 8),
                "fingerprint", "health-" + id, "status", status)));
    }

    private String findingStatus(Tenant tenant, UUID id) {
        return tenantExecution.run(tenant, () -> jdbc.queryForObject("select status from findings where id=:id", Map.of("id", id), String.class));
    }

    private void check(Tenant tenant, String rule, String id, String type, String kind, String setting, boolean bad,
                       Map<String, Object> base) {
        UUID preview = previews.start(rule, new AiGridRulePreviewService.StartCommand("1.0.0", List.of(tenant.getId()),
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
        String family = switch (artifact.nativeKind()) {
            case "AWS_OPENSEARCH_SERVERLESS_COLLECTION" -> "AWS_VECTOR_STORES";
            case "AWS_IAM_ROLE" -> "IAM_GLOBAL";
            case "AWS_SAGEMAKER_MODEL" -> "SAGEMAKER_MODELS";
            default -> "SAGEMAKER_COMPUTE";
        };
        capabilities.registerRun(tenant, run, "AWS", connector, "123456789012", List.of("us-east-1"), List.of(family));
        // The scanner reads IAM as one global scope, not per region.
        ingest(tenant, connector, run, family, "IAM_GLOBAL".equals(family) ? "GLOBAL" : "us-east-1", observedAt, List.of(artifact), List.of());
        capabilities.finalizeRun(tenant, run);
        tenantExecution.run(tenant, () -> assessments.evaluateRun(tenant, run, CHECKED));
    }

    private void release(Tenant tenant, String... rules) {
        TenantContext.runAsPlatform(() -> {
            jdbc.update("update platform.ai_grid_policy_distribution set available=true, rollout_stage='DEV', canary_tenant_ids_json=cast(:tenants as jsonb),"
                    + " default_selection='REQUIRED', pinned_version='1.0.0', approved_package_digest=null,"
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
        ingest(tenant, connector, run, family, "us-east-1", observedAt, artifacts, relationships);
    }

    private void ingest(Tenant tenant, UUID connector, UUID run, String family, String region, Instant observedAt,
                        List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships) {
        ingest(tenant, connector, run, family, region, observedAt, artifacts, relationships, ScopeStatus.COMPLETE);
    }

    private void ingest(Tenant tenant, UUID connector, UUID run, String family, String region, Instant observedAt,
                        List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships, ScopeStatus status) {
        String scope = "AWS:123456789012:" + region + ":" + family;
        observations.ingest(tenant, new ObservationEnvelopeV1(AiSecurityObservationService.CONTRACT_VERSION, run, connector,
                tenant.getId(), "AWS", "123456789012", region, family, scope, 0, 1, run + ":" + scope + ":0",
                family + run, observedAt, status, artifacts, relationships, List.of()));
    }

    private void assertResults(Tenant tenant, Map<String, UUID> ids, String... expected) {
        assertEquals(List.of(expected), RULES.stream().map(rule -> answer(tenant, ids, rule)).toList());
    }

    /** A previewed rule's result, or a live rule's latest decision for the bucket. */
    private String answer(Tenant tenant, Map<String, UUID> ids, String rule) {
        if (!LIVE.contains(rule)) return result(tenant, ids.get(rule));
        return tenantExecution.run(tenant, () -> jdbc.queryForObject("""
                select r.decision||'|'||r.reason_code from ai_grid_assessments r join ai_security_artifacts a on a.id=r.subject_id
                 where r.policy_id=:rule and a.native_kind='AWS_S3_BUCKET' order by r.evaluated_at desc, r.evaluation_as_of desc limit 1
                """, Map.of("rule", rule), (rs, row) -> word(rs.getString(1))));
    }

    private static String word(String decision) {
        return decision.startsWith("NOT_APPLICABLE|REPORTED_BY_") ? "SKIP"
                : decision.startsWith("NO_DECISION|") ? "UNKNOWN" : decision.split("\\|")[0];
    }

    private String result(Tenant tenant, UUID previewId) {
        return tenantExecution.run(tenant, () -> jdbc.queryForObject(
                "select decision||'|'||reason_code from ai_grid_preview_results where preview_id=:id", Map.of("id", previewId),
                (rs, row) -> word(rs.getString(1))));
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
