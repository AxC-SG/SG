package com.prototype.vulnwatch.aisecurity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.FindingWorkflowUpdateRequest;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.FindingWorkflowService;
import com.prototype.vulnwatch.service.IngestionJobWorkerService;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/** A tenant's on/off switch and the platform's pause, resume, new version and retirement, through the real evaluator. */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class AiGridPolicySwitchPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_grid_policy_switch");

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @MockitoBean private IngestionJobWorkerService ingestionJobWorkerService;
    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;
    @Autowired private TenantService tenants;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantSchemaExecutionService execution;
    @Autowired private NamedParameterJdbcTemplate jdbc;
    @Autowired private TransactionTemplate transactions;
    @Autowired private AiGridAssessmentService assessments;
    @Autowired private AiGridAssessmentWorker worker;
    @Autowired private AiGridPolicySwitchService policySwitch;
    @Autowired private AiGridApiService api;
    @Autowired private FindingWorkflowService workflow;
    private static final String SCOPE = """
            insert into ai_security_snapshot_scopes(id,tenant_id,run_id,provider,account_id,region,resource_family,scope_key,status,started_at,completed_at)
            values (gen_random_uuid(),:tenant,:run,'AWS','123456789012','us-east-1','AWS_BEDROCK_AGENT','AWS:switch','COMPLETE',:at,:at)
            """;

    @Test
    void turningAPolicyOffDefersItsFindingsAndTurningItOnRestoresThem() {
        Tenant tenant = tenant();
        Tenant other = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        UUID agent = scan(tenant, policy, UUID.randomUUID(), true);
        scan(other, policy, UUID.randomUUID(), true);
        assertEquals(1, view(tenant, policy).openFindings());

        assertEquals(1, policySwitch.setEnabled(tenant, policy, false, "Not used here", "admin").affectedFindings());
        assertEquals("SUPPRESSED|DEFERRED|" + policy, finding(tenant, policy));
        assertEquals("OPEN", finding(other, policy), "Another tenant is not affected");
        assertEquals("DISABLED", view(tenant, policy).selection());
        assertEquals("ENABLED", view(other, policy).selection());
        assertEquals(0, policySwitch.setEnabled(tenant, policy, false, "again", "admin").affectedFindings(), "A repeat does nothing");

        // While it is off nothing is checked, and an assessment that was already asked for changes nothing.
        long before = assessments(tenant, policy);
        scan(tenant, policy, agent, true);
        assertEquals(before, assessments(tenant, policy));
        assertEquals("SUPPRESSED|DEFERRED|" + policy, finding(tenant, policy));

        assertEquals(1, policySwitch.setEnabled(tenant, policy, true, "Needed again", "admin").affectedFindings());
        worker.recover();
        assertEquals("OPEN", finding(tenant, policy));
        assertTrue(assessments(tenant, policy) > before, "The latest scan is checked again");
        assertEquals(List.of("DISABLED:admin", "ENABLED:admin"), execution.run(tenant, () -> jdbc.queryForList(
                "select selection||':'||actor from ai_grid_policy_selection_history where policy_id=:id order by changed_at",
                Map.of("id", policy), String.class)));
    }

    @Test
    void aProblemFixedWhileThePolicyWasOffIsResolvedAfterItIsTurnedOn() {
        Tenant tenant = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        UUID agent = scan(tenant, policy, UUID.randomUUID(), true);
        policySwitch.setEnabled(tenant, policy, false, null, "admin");
        scan(tenant, policy, agent, false);
        assertEquals("SUPPRESSED|DEFERRED|" + policy, finding(tenant, policy));

        policySwitch.setEnabled(tenant, policy, true, null, "admin");
        worker.recover();
        assertEquals("RESOLVED", finding(tenant, policy));
    }

    @Test
    void aResourceRemovedWhileThePolicyWasOffDoesNotComeBack() {
        Tenant tenant = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        UUID agent = scan(tenant, policy, UUID.randomUUID(), true);
        policySwitch.setEnabled(tenant, policy, false, null, "admin");
        // The next complete scan of the same scope no longer sees the agent.
        execution.run(tenant, () -> {
            jdbc.update("update ai_security_artifacts set active=false where id=:id", Map.of("id", agent));
            jdbc.update(SCOPE, new MapSqlParameterSource().addValue("tenant", tenant.getId()).addValue("run", UUID.randomUUID())
                    .addValue("at", Timestamp.from(Instant.now())));
            return null;
        });

        assertEquals(0, policySwitch.setEnabled(tenant, policy, true, null, "admin").affectedFindings());
        assertEquals("AUTO_CLOSED", finding(tenant, policy));
    }

    @Test
    void turningAPolicyOffWhileItIsBeingCheckedStillDefersItsFindings() throws Exception {
        Tenant tenant = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        scan(tenant, policy, UUID.randomUUID(), true);
        UUID run = execution.run(tenant, () -> jdbc.queryForObject(
                "select run_id from ai_security_snapshot_scopes order by completed_at desc limit 1", Map.of(), UUID.class));

        // The admin's request arrives after the check has picked its policies and holds the tenant lock.
        AtomicReference<CompletableFuture<?>> request = new AtomicReference<>();
        execution.run(tenant, () -> assessments.evaluateCurrent(tenant, run, Set.of(policy), () -> {
            if (request.get() == null) request.set(CompletableFuture.supplyAsync(
                    () -> policySwitch.setEnabled(tenant, policy, false, null, "admin")));
        }));
        request.get().get(30, TimeUnit.SECONDS);
        assertEquals("SUPPRESSED|DEFERRED|" + policy, finding(tenant, policy));
    }

    @Test
    void aResourceExcludedFromAPolicyHasItsFindingClosed() {
        Tenant tenant = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        UUID agent = scan(tenant, policy, UUID.randomUUID(), true);
        assertEquals("OPEN", finding(tenant, policy));
        execution.run(tenant, () -> jdbc.update("""
                insert into ai_grid_policy_artifact_overrides (id,tenant_id,policy_id,artifact_id,override,created_by)
                values (gen_random_uuid(),:tenant,:id,:agent,'EXCLUDED','admin')
                """, Map.of("tenant", tenant.getId(), "id", policy, "agent", agent)));
        scan(tenant, policy, agent, true);
        assertEquals("AUTO_CLOSED", finding(tenant, policy));
    }

    @Test
    void aFindingAPersonDeferredStaysDeferred() {
        Tenant tenant = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        scan(tenant, policy, UUID.randomUUID(), true);
        execution.run(tenant, () -> workflow.updateWorkflow(findingId(policy), new FindingWorkflowUpdateRequest("SUPPRESSED",
                null, null, "Planned for next month", Instant.now().plus(5, ChronoUnit.DAYS), "analyst")));

        assertEquals(0, policySwitch.setEnabled(tenant, policy, false, null, "admin").affectedFindings());
        assertEquals(0, policySwitch.setEnabled(tenant, policy, true, null, "admin").affectedFindings());
        assertEquals("SUPPRESSED|DEFERRED", finding(tenant, policy));
    }

    @Test
    void theExpiryJobNeverReopensAFindingWhosePolicyIsOff() {
        Tenant tenant = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        scan(tenant, policy, UUID.randomUUID(), true);
        // Even a workspace where every exception needs an approved request can turn a policy off.
        execution.run(tenant, () -> jdbc.update("""
                insert into finding_exception_policy (tenant_id,finding_kind,severity,max_days,request_required,distinct_approver)
                values (:tenant,'AI_POSTURE','HIGH',30,true,true)
                """, Map.of("tenant", tenant.getId())));
        assertEquals(1, policySwitch.setEnabled(tenant, policy, false, null, "admin").affectedFindings());
        assertEquals(0, execution.run(tenant, () -> jdbc.queryForObject(
                "select count(*) from findings where policy_id=:id and suppressed_until is not null", Map.of("id", policy), Integer.class)));
        workflow.reopenExpiredSuppressions();
        assertEquals("SUPPRESSED|DEFERRED|" + policy, finding(tenant, policy));
    }

    @Test
    void anAttackPathFindingFollowsThePolicyThatOwnsItsCorrelation() {
        Tenant tenant = tenant();
        String[] path = TenantContext.runAsPlatform(() -> jdbc.queryForObject("""
                select policy_id,evaluation_definition_json#>>'{correlationPath,correlationId}'
                  from %s p where evaluation_mode='CORRELATION_PATH' order by policy_id limit 1
                """.formatted(AiGridPolicyResolution.live()), Map.of(), (rs, row) -> new String[] {rs.getString(1), rs.getString(2)}));
        execution.run(tenant, () -> jdbc.update("""
                insert into findings (id,display_id,tenant_id,finding_kind,fingerprint,workflow_class,policy_id,policy_version,status,
                    decision_state,creation_source,matched_by,confidence_score,risk_score,first_observed_at,last_observed_at,created_at,updated_at)
                values (gen_random_uuid(),'P-1',:tenant,'AI_EXPOSURE','attack-path','EXPOSURE_FINDING',:id,'1.0.0','OPEN',
                    'AFFECTED','AI_SECURITY','ai-grid-correlation',1,7,now(),now(),now(),now())
                """, Map.of("tenant", tenant.getId(), "id", path[1])));

        assertEquals(1, policySwitch.setEnabled(tenant, path[0], false, null, "admin").affectedFindings());
        assertEquals("SUPPRESSED|DEFERRED|" + path[0], finding(tenant, path[1]));
        assertEquals(1, policySwitch.setEnabled(tenant, path[0], true, null, "admin").affectedFindings());
        assertEquals("OPEN", finding(tenant, path[1]));
    }

    @Test
    void pausingResumingAndRetiringReachEveryTenantAndKeepItsOwnChoice() {
        Tenant on = tenant();
        Tenant off = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        scan(on, policy, UUID.randomUUID(), true);
        scan(off, policy, UUID.randomUUID(), true);
        reconcile(on, off);
        policySwitch.setEnabled(off, policy, false, null, "admin");

        platform("update platform.ai_grid_policy_distribution set paused=true where policy_id=:id", policy);
        reconcile(on, off);
        assertEquals("SUPPRESSED|DEFERRED|" + policy, finding(on, policy));
        assertThrows(ResponseStatusException.class, () -> policySwitch.setEnabled(on, policy, false, null, "admin"));

        platform("update platform.ai_grid_policy_distribution set paused=false where policy_id=:id", policy);
        reconcile(on, off);
        assertEquals("OPEN", finding(on, policy));
        assertEquals("SUPPRESSED|DEFERRED|" + policy, finding(off, policy), "The tenant's own choice survives a pause");
        assertEquals(0, policySwitch.reconcile(on), "A repeat finds nothing to do");

        platform("update platform.ai_grid_policy_versions set lifecycle='RETIRED',catalog_status='RETIRED' where policy_id=:id", policy);
        reconcile(on, off);
        assertEquals("AUTO_CLOSED", finding(on, policy));
        assertEquals("AUTO_CLOSED", finding(off, policy));
        assertEquals(0, policySwitch.reconcile(on));
    }

    @Test
    void aNewVersionIsCheckedForEveryTenantAndUpdatesTheSameFinding() {
        Tenant tenant = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        scan(tenant, policy, UUID.randomUUID(), true);
        reconcile(tenant);
        UUID finding = execution.run(tenant, () -> findingId(policy));
        platform("""
                insert into platform.ai_grid_policy_versions
                select (jsonb_populate_record(p,jsonb_build_object('version','1.1.0','lifecycle','DRAFT','package_digest','next'))).*
                  from platform.ai_grid_policy_versions p where policy_id=:id
                """, policy);
        platform("update platform.ai_grid_policy_versions set lifecycle='SUPERSEDED' where policy_id=:id and version='1.0.0'", policy);
        platform("update platform.ai_grid_policy_versions set lifecycle='PUBLISHED' where policy_id=:id and version='1.1.0'", policy);

        reconcile(tenant);
        worker.recover();
        assertEquals(List.of(finding + "|OPEN|1.1.0"), execution.run(tenant, () -> jdbc.queryForList(
                "select id||'|'||status||'|'||policy_version from findings where policy_id=:id", Map.of("id", policy), String.class)));
    }

    @Test
    void aTenantWithoutAScanStartsWithEveryLivePolicyOn() {
        Tenant tenant = tenant();
        String policy = policy("1.0.0", "PUBLISHED");
        reconcile(tenant);
        assertEquals("ENABLED", view(tenant, policy).selection());
        assertTrue(api.policies(tenant).stream().allMatch(view -> "ENABLED".equals(view.selection())));
        scan(tenant, policy, UUID.randomUUID(), true);
        assertEquals("OPEN", finding(tenant, policy));

        policySwitch.setEnabled(tenant, policy, false, null, "admin");
        var all = policySwitch.enableAll(tenant, "Back to the default", "admin");
        assertEquals(1, all.turnedOn());
        assertEquals("OPEN", finding(tenant, policy));
        assertThrows(ResponseStatusException.class, () -> policySwitch.setEnabled(tenant, "NO_SUCH_POLICY", false, null, "admin"));
    }

    private void reconcile(Tenant... each) { for (Tenant tenant : each) policySwitch.reconcile(tenant); }

    private void platform(String sql, String policy) {
        TenantContext.runAsPlatform(() -> jdbc.update(sql, Map.of("id", policy)));
    }

    private AiGridApiService.PolicyView view(Tenant tenant, String policy) {
        return api.policies(tenant).stream().filter(view -> view.policyId().equals(policy)).findFirst().orElseThrow();
    }

    /** STATUS, then the exception type and the policy that deferred it when there are any. */
    private String finding(Tenant tenant, String policy) {
        return execution.run(tenant, () -> jdbc.queryForObject(
                "select concat_ws('|',status,exception_type,suppressed_by_policy_id) from findings where policy_id=:id",
                Map.of("id", policy), String.class));
    }

    private UUID findingId(String policy) {
        return jdbc.queryForObject("select id from findings where policy_id=:id", Map.of("id", policy), UUID.class);
    }

    private long assessments(Tenant tenant, String policy) {
        return execution.run(tenant, () -> jdbc.queryForObject("select count(*) from ai_grid_assessments where policy_id=:id",
                Map.of("id", policy), Long.class));
    }

    private Tenant tenant() {
        Tenant tenant = tenants.createTenant("Switch " + UUID.randomUUID(), "switch-" + UUID.randomUUID(), "pilot", null);
        migrations.provisionNewTenant(tenant);
        return tenant;
    }

    private String policy(String version, String lifecycle) {
        String id = "SWITCH_" + UUID.randomUUID();
        TenantContext.runAsPlatform(() -> {
            jdbc.update("""
                    insert into platform.ai_grid_policy_versions(policy_id,version,name,description,severity,lifecycle,workflow_class,
                      artifact_types_json,native_kinds_json,required_resource_families_json,required_facts_json,predicate_json,
                      reason_code,remediation,published_at,provider,evaluation_mode,evaluation_definition_json,release_family,package_digest)
                    values (:id,:version,'Switch policy','Test','HIGH',:lifecycle,'POSTURE_FINDING',
                      '["AI_AGENT"]','[]','[]',
                      '[{"factKey":"test.failure","valueType":"BOOLEAN","evidenceClasses":["CONFIGURATION"],"maxAgeSeconds":3600}]',
                      '{"fact":"test.failure","eq":true}','TEST_FAILURE','Fix',now(),'AWS','ARTIFACT_FACTS',
                      '{"mode":"ARTIFACT_FACTS","artifactFacts":{"predicate":{"fact":"test.failure","eq":true}}}','AGCF_PHASE_2','test')
                    """, Map.of("id", id, "version", version, "lifecycle", lifecycle));
            return jdbc.update("insert into platform.ai_grid_policy_distribution(policy_id,updated_by) values (:id,'test')", Map.of("id", id));
        });
        return id;
    }

    /** Stores one complete scan of one agent and checks the policy against it, as a normal scan does. */
    private UUID scan(Tenant tenant, String policy, UUID agent, boolean fails) {
        return execution.run(tenant, () -> {
            UUID run = UUID.randomUUID();
            transactions.executeWithoutResult(status -> {
                var row = new MapSqlParameterSource().addValue("tenant", tenant.getId()).addValue("run", run).addValue("agent", agent)
                        .addValue("body", UUID.randomUUID()).addValue("manifest", UUID.randomUUID())
                        .addValue("at", Timestamp.from(Instant.now())).addValue("value", Boolean.toString(fails));
                jdbc.update("""
                        insert into ai_security_artifacts(id,tenant_id,provider,provider_resource_id,artifact_type,native_kind,name,account_id,region,first_observed_at,last_observed_at)
                        values (:agent,:tenant,'AWS',cast(:agent as text),'AI_AGENT','AWS_BEDROCK_AGENT','Switch agent','123456789012','us-east-1',:at,:at)
                        on conflict (id) do update set last_observed_at=excluded.last_observed_at
                        """, row);
                jdbc.update("""
                        insert into ai_grid_snapshot_bodies(id,tenant_id,content_hash,byte_size,redaction_profile,content_json)
                        values (:body,:tenant,cast(:body as text),128,'STATIC_METADATA_V1','{"artifactType":"AI_AGENT","nativeKind":"AWS_BEDROCK_AGENT","accountId":"123456789012","region":"us-east-1"}')
                        """, row);
                jdbc.update("""
                        insert into ai_grid_snapshot_manifests(id,tenant_id,run_id,artifact_id,scope_key,body_id,schema_version,observed_at)
                        values (:manifest,:tenant,:run,:agent,'AWS:switch',:body,'1.0.0',:at)
                        """, row);
                jdbc.update(SCOPE, row);
                jdbc.update("""
                        insert into ai_grid_facts(id,tenant_id,run_id,artifact_id,snapshot_manifest_id,fact_key,value_type,value_json,state,provenance,evidence_class,source,observed_at,fact_schema_version)
                        values (gen_random_uuid(),:tenant,:run,:agent,:manifest,'test.failure','BOOLEAN',cast(:value as jsonb),'KNOWN','PROVIDER_API','CONFIGURATION','test',:at,'1.0.0')
                        """, row);
            });
            assessments.evaluateCurrent(tenant, run, Set.of(policy), () -> {});
            return agent;
        });
    }
}
