package com.prototype.vulnwatch.aisecurity;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ObservationEnvelopeV1;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.RelationshipObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiGridCapabilityService;
import com.prototype.vulnwatch.aisecurity.service.AiGridSystemService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityAwsConnectorService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityObservationService;
import com.prototype.vulnwatch.aisecurity.service.AiSecuritySyncRunFacade;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.IngestionJobWorkerService;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.time.Instant;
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

/** A harness and the runtime AWS created for it are one agent and one system; an incomplete scan retires neither. */
@PostgresIntegrationTest
@TestPropertySource(properties = "spring.main.allow-circular-references=true")
class AiAgentCoreInventoryPostgresIntegrationTest {
    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_agentcore_inventory");
    private static final String CORE = "arn:aws:bedrock-agentcore:us-east-1:123456789012:";
    private static final String HARNESS = CORE + "harness/helper-1";
    private static final String OWNED = CORE + "runtime/helper_env-1";
    private static final String CODE = CORE + "runtime/research-1";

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
    @Autowired private AiGridSystemService systems;
    @Autowired private AiSecurityApiService api;
    @Autowired private NamedParameterJdbcTemplate jdbc;

    @Test
    void aHarnessAndItsRuntimeAreOneAgentAndOneSystem() {
        Tenant tenant = tenants.createTenant("AgentCore Inventory Co", "agentcore-inventory-co", "pilot", null);
        migrations.provisionNewTenant(tenant);
        UUID connector = connectors.save(tenant, new AiSecurityAwsConnectorService.ConnectorConfigRequest("123456789012",
                "arn:aws:iam::123456789012:role/NoScanPilotReadOnly", null, List.of("us-east-1"), true)).id();

        UUID first = scan(tenant, connector, ScopeStatus.COMPLETE, true);
        tenantExecution.run(tenant, () -> {
            systems.deriveForRun(tenant, first);
            return null;
        });

        assertEquals(2, api.summary(tenant).logicalAgentCount(), "The harness and the runtime a customer deployed");
        assertEquals(List.of(HARNESS, CODE), tenantExecution.run(tenant, () -> jdbc.queryForList("""
                select a.provider_resource_id from ai_grid_systems s join ai_security_artifacts a on a.id=s.root_artifact_id
                 where a.native_kind in ('AWS_AGENTCORE_HARNESS','AWS_AGENTCORE_RUNTIME') order by 1
                """, Map.of(), String.class)));

        // AWS stopped answering half way: nothing that was not listed is treated as deleted.
        scan(tenant, connector, ScopeStatus.PARTIAL, false);
        assertEquals(2, api.summary(tenant).logicalAgentCount());
        // A complete scan without the harness retires it.
        scan(tenant, connector, ScopeStatus.COMPLETE, false);
        assertEquals(1, api.summary(tenant).logicalAgentCount());
    }

    private UUID scan(Tenant tenant, UUID connector, ScopeStatus harnesses, boolean harnessListed) {
        UUID run = runs.start(tenant).getId();
        capabilities.registerRun(tenant, run, "AWS", connector, "123456789012", List.of("us-east-1"),
                List.of("AWS_AGENTCORE_RUNTIMES", "AWS_AGENTCORE_HARNESSES"));
        ingest(tenant, connector, run, "AWS_AGENTCORE_RUNTIMES", ScopeStatus.COMPLETE, List.of(
                runtime(OWNED, true), runtime(CODE, false)), List.of());
        ingest(tenant, connector, run, "AWS_AGENTCORE_HARNESSES", harnesses, harnessListed ? List.of(new ArtifactObservation(HARNESS,
                        "AI_AGENT", "AWS_AGENTCORE_HARNESS", "helper", Map.of("status", "READY", "harnessId", "helper-1"))) : List.of(),
                harnessListed ? List.of(new RelationshipObservation(HARNESS, OWNED, "HAS_COMPONENT", Map.of())) : List.of());
        capabilities.finalizeRun(tenant, run);
        return run;
    }

    private static ArtifactObservation runtime(String arn, boolean managed) {
        return new ArtifactObservation(arn, "AI_COMPONENT", "AWS_AGENTCORE_RUNTIME", managed ? "helper_env" : "research", Map.of(
                "status", "READY", "stableRuntimeArnObserved", true, "authoritativeWorkloadBoundaryObserved", true,
                "stableMembershipObserved", true, "managedByHarness", managed, "agentCoreRootQualified", !managed));
    }

    private void ingest(Tenant tenant, UUID connector, UUID run, String family, ScopeStatus status,
                        List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships) {
        String scope = "AWS:123456789012:us-east-1:" + family;
        observations.ingest(tenant, new ObservationEnvelopeV1(AiSecurityObservationService.CONTRACT_VERSION, run, connector,
                tenant.getId(), "AWS", "123456789012", "123456789012", "us-east-1", family, scope, 0, 1,
                run + ":" + scope + ":0", family + run, Instant.now(), status, artifacts, relationships, List.of()));
    }
}
