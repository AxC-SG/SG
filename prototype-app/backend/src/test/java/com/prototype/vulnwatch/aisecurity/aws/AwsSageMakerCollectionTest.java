package com.prototype.vulnwatch.aisecurity.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.aws.AwsBedrockDiscoveryService.ScopePayload;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityDigestService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityMetadataSanitizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetGatewayResponse;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.iam.model.IamException;
import software.amazon.awssdk.services.iam.model.ListAttachedRolePoliciesRequest;
import software.amazon.awssdk.services.sagemaker.SageMakerClient;
import software.amazon.awssdk.services.sagemaker.model.*;

class AwsSageMakerCollectionTest {
    private static final String ACCOUNT = "111122223333";
    private static final String MODEL = "arn:aws:sagemaker:us-east-1:111122223333:model/m";
    private static final String NOTEBOOK = "arn:aws:sagemaker:us-east-1:111122223333:notebook-instance/n";
    private static final String ROLE = "arn:aws:iam::111122223333:role/ml";
    private static final SageMakerException DENIED = (SageMakerException) SageMakerException.builder().statusCode(400)
            .awsErrorDetails(AwsErrorDetails.builder().errorCode("AccessDeniedException").build()).build();

    private final SageMakerClient client = mock(SageMakerClient.class);
    private final IamClient iam = mock(IamClient.class);
    private final AwsBedrockDiscoveryService service = new AwsBedrockDiscoveryService(
            null, null, null, new ObjectMapper(), null, null, null, null, null, null,
            new AiSecurityDigestService("01234567890123456789012345678901", "v1", "", ""), false, 10_000);

    @BeforeEach
    void emptyAccountWithOneModelAndOneNotebook() {
        when(client.listDomains(any(ListDomainsRequest.class))).thenReturn(ListDomainsResponse.builder().build());
        when(client.listModelPackageGroups(any(ListModelPackageGroupsRequest.class))).thenReturn(ListModelPackageGroupsResponse.builder().build());
        when(client.listModelPackages(any(ListModelPackagesRequest.class))).thenReturn(ListModelPackagesResponse.builder().build());
        when(client.listEndpointConfigs(any(ListEndpointConfigsRequest.class))).thenReturn(ListEndpointConfigsResponse.builder().build());
        when(client.listEndpoints(any(ListEndpointsRequest.class))).thenReturn(ListEndpointsResponse.builder().build());
        when(client.listTrainingJobs(any(ListTrainingJobsRequest.class))).thenReturn(ListTrainingJobsResponse.builder().build());
        when(client.listProcessingJobs(any(ListProcessingJobsRequest.class))).thenReturn(ListProcessingJobsResponse.builder().build());
        when(client.listTransformJobs(any(ListTransformJobsRequest.class))).thenReturn(ListTransformJobsResponse.builder().build());
        when(client.listPipelines(any(ListPipelinesRequest.class))).thenReturn(ListPipelinesResponse.builder().build());
        when(client.listModels(any(ListModelsRequest.class))).thenReturn(ListModelsResponse.builder()
                .models(ModelSummary.builder().modelName("m").build()).build());
        when(client.listNotebookInstances(any(ListNotebookInstancesRequest.class))).thenReturn(ListNotebookInstancesResponse.builder()
                .notebookInstances(NotebookInstanceSummary.builder().notebookInstanceName("n").build()).build());
        model(true);
        notebook(RootAccess.DISABLED);
        when(iam.listAttachedRolePolicies(any(ListAttachedRolePoliciesRequest.class)))
                .thenThrow(IamException.builder().statusCode(403).message("denied").build());
    }

    @Test
    void recordsNetworkIsolationAndRootAccessBothWays() {
        Map<String, ScopePayload> safe = collect();
        assertEquals(true, artifact(safe, "SAGEMAKER_MODELS", MODEL).attributes().get("sagemakerNetworkIsolationEnabled"));
        assertEquals(false, artifact(safe, "SAGEMAKER_COMPUTE", NOTEBOOK).attributes().get("sagemakerRootAccessEnabled"));

        model(false);
        notebook(RootAccess.ENABLED);
        Map<String, ScopePayload> risky = collect();
        assertEquals(false, artifact(risky, "SAGEMAKER_MODELS", MODEL).attributes().get("sagemakerNetworkIsolationEnabled"));
        assertEquals(true, artifact(risky, "SAGEMAKER_COMPUTE", NOTEBOOK).attributes().get("sagemakerRootAccessEnabled"));
    }

    @Test
    void storageKeysAreRecordedForNotebooksDomainsAndEndpointConfigurations() {
        assertEquals(false, artifact(collect(), "SAGEMAKER_COMPUTE", NOTEBOOK).attributes().get("sagemakerStorageCustomerManagedKey"));
        when(client.describeNotebookInstance(any(DescribeNotebookInstanceRequest.class))).thenReturn(
                DescribeNotebookInstanceResponse.builder().notebookInstanceArn(NOTEBOOK).notebookInstanceName("n")
                        .roleArn(ROLE).instanceType("ml.t3.medium").kmsKeyId("arn:aws:kms:us-east-1:111122223333:key/k").build());
        String domain = "arn:aws:sagemaker:us-east-1:111122223333:domain/d-1";
        when(client.listDomains(any(ListDomainsRequest.class))).thenReturn(ListDomainsResponse.builder()
                .domains(software.amazon.awssdk.services.sagemaker.model.DomainDetails.builder().domainId("d-1").build()).build());
        when(client.describeDomain(any(software.amazon.awssdk.services.sagemaker.model.DescribeDomainRequest.class))).thenReturn(
                software.amazon.awssdk.services.sagemaker.model.DescribeDomainResponse.builder().domainId("d-1")
                        .domainArn(domain).domainName("d").authMode("IAM")
                        .vpcId("vpc-1").appNetworkAccessType("PublicInternetOnly").build());
        Map<String, ScopePayload> scopes = collect();
        assertEquals(true, artifact(scopes, "SAGEMAKER_COMPUTE", NOTEBOOK).attributes().get("sagemakerStorageCustomerManagedKey"));
        assertEquals(false, artifact(scopes, "SAGEMAKER_DOMAINS", domain).attributes().get("sagemakerStorageCustomerManagedKey"));
        assertEquals("PublicInternetOnly", artifact(scopes, "SAGEMAKER_DOMAINS", domain).attributes().get("appNetworkAccessType"));

        // Endpoint configurations: serverless variants and instance types with local NVMe storage cannot take a key.
        assertEquals(true, AwsBedrockDiscoveryService.endpointStorageCustomerManagedKey("arn:aws:kms:k", List.of("ml.m5.large")));
        assertEquals(false, AwsBedrockDiscoveryService.endpointStorageCustomerManagedKey(null, List.of("ml.m5.large", "ml.c5.xlarge")));
        for (String local : List.of("ml.m5d.large", "ml.g4dn.xlarge", "ml.g5.2xlarge", "ml.p4d.24xlarge", "ml.inf2.xlarge")) {
            assertNull(AwsBedrockDiscoveryService.endpointStorageCustomerManagedKey(null, List.of("ml.m5.large", local)), local);
        }
        assertNull(AwsBedrockDiscoveryService.endpointStorageCustomerManagedKey(null, java.util.Arrays.asList((String) null)),
                "A serverless variant has no volume");
        assertNull(AwsBedrockDiscoveryService.endpointStorageCustomerManagedKey(null, List.of()));
    }

    @Test
    void missingSettingsAreLeftOut() {
        model(null);
        notebook(null);
        Map<String, ScopePayload> scopes = collect();
        assertFalse(artifact(scopes, "SAGEMAKER_MODELS", MODEL).attributes().containsKey("sagemakerNetworkIsolationEnabled"));
        assertFalse(artifact(scopes, "SAGEMAKER_COMPUTE", NOTEBOOK).attributes().containsKey("sagemakerRootAccessEnabled"));
    }

    @Test
    void oneDeniedFamilyDoesNotBlockTheOthers() {
        when(client.listModels(any(ListModelsRequest.class))).thenThrow(DENIED);
        Map<String, ScopePayload> scopes = collect();

        assertEquals(ScopeStatus.UNAUTHORIZED, scopes.get("SAGEMAKER_MODELS").status());
        assertTrue(scopes.get("SAGEMAKER_MODELS").diagnostics().get(0).missingPermissions().contains("sagemaker:ListModels"));
        scopes.values().stream().filter(scope -> !"SAGEMAKER_MODELS".equals(scope.family()))
                .forEach(scope -> assertEquals(ScopeStatus.COMPLETE, scope.status(), scope.family()));
    }

    @Test
    void deniedDomainsFailOnlyTheFamiliesThatNeedDomains() {
        when(client.listDomains(any(ListDomainsRequest.class))).thenThrow(DENIED);
        Set<String> failed = collect().values().stream().filter(scope -> scope.status() != ScopeStatus.COMPLETE)
                .map(ScopePayload::family).collect(Collectors.toSet());
        assertEquals(Set.of("SAGEMAKER_DOMAINS", "SAGEMAKER_SPACES", "SAGEMAKER_NETWORKING", "SAGEMAKER_EXECUTION_ROLES"), failed);
    }

    @Test
    void modelAndNotebookRolesAreLinkedEvenWhenTheirPermissionsAreDenied() {
        Map<String, ScopePayload> scopes = collect();
        for (String family : List.of("SAGEMAKER_MODELS", "SAGEMAKER_COMPUTE")) {
            assertEquals(ScopeStatus.COMPLETE, scopes.get(family).status());
            assertEquals(false, artifact(scopes, family, ROLE).attributes().get("iamEvidenceAvailable"));
            assertFalse(artifact(scopes, family, ROLE).attributes().containsKey("iamWildcardActions"));
            assertEquals("USES_EXECUTION_ROLE", scopes.get(family).relationships().get(0).relationshipType());
            assertEquals("IAM_ROLE_EVIDENCE_PARTIAL", scopes.get(family).diagnostics().get(0).code());
        }
    }

    @Test
    void anEndpointRefersToTheSameModelWithoutReplacingItsSettings() {
        when(client.listEndpointConfigs(any(ListEndpointConfigsRequest.class))).thenReturn(ListEndpointConfigsResponse.builder()
                .endpointConfigs(EndpointConfigSummary.builder().endpointConfigName("c").build()).build());
        when(client.describeEndpointConfig(any(DescribeEndpointConfigRequest.class))).thenReturn(DescribeEndpointConfigResponse.builder()
                .endpointConfigArn("arn:c").endpointConfigName("c")
                .productionVariants(ProductionVariant.builder().modelName("m").build()).build());
        List<ScopePayload> ordered = collectInOrder();
        List<String> families = ordered.stream().map(ScopePayload::family).toList();
        ArtifactObservation reference = ordered.stream().filter(s -> "SAGEMAKER_ENDPOINT_CONFIGURATIONS".equals(s.family()))
                .flatMap(s -> s.artifacts().stream()).filter(a -> MODEL.equals(a.providerResourceId())).findFirst().orElseThrow();

        assertEquals("AWS_SAGEMAKER_MODEL", reference.nativeKind());
        assertTrue(reference.attributes().isEmpty());
        assertTrue(families.indexOf("SAGEMAKER_MODELS") < families.indexOf("SAGEMAKER_ENDPOINT_CONFIGURATIONS"));
    }

    @Test
    void everyValueSurvivesTheStorageSanitizer() {
        for (ScopePayload scope : collect().values()) {
            for (ArtifactObservation artifact : scope.artifacts()) {
                assertEquals(artifact.attributes(), new AiSecurityMetadataSanitizer()
                        .sanitize("AWS", artifact.nativeKind(), artifact.attributes()).attributes());
            }
        }
    }

    @Test
    void gatewayPolicyModeKeepsNoneApartFromUnknown() {
        assertEquals("NONE", AwsAgentCoreReader.gatewayPolicyMode(GetGatewayResponse.builder().build()));
        assertEquals("ENFORCE", AwsAgentCoreReader.gatewayPolicyMode(GetGatewayResponse.builder()
                .policyEngineConfiguration(c -> c.mode("ENFORCE")).build()));
        assertEquals("LOG_ONLY", AwsAgentCoreReader.gatewayPolicyMode(GetGatewayResponse.builder()
                .policyEngineConfiguration(c -> c.mode("LOG_ONLY")).build()));
        assertEquals("UNKNOWN", AwsAgentCoreReader.gatewayPolicyMode(GetGatewayResponse.builder()
                .policyEngineConfiguration(c -> c.arn("a")).build()));
        assertEquals(Map.of("policyEngineMode", "ENFORCE"), new AiSecurityMetadataSanitizer()
                .sanitize("AWS", "AWS_AGENTCORE_GATEWAY", Map.of("policyEngineMode", "ENFORCE")).attributes());
    }

    private void model(Boolean isolated) {
        when(client.describeModel(any(DescribeModelRequest.class))).thenReturn(DescribeModelResponse.builder()
                .modelArn(MODEL).modelName("m").executionRoleArn(ROLE).enableNetworkIsolation(isolated).build());
    }

    private void notebook(RootAccess access) {
        when(client.describeNotebookInstance(any(DescribeNotebookInstanceRequest.class))).thenReturn(
                DescribeNotebookInstanceResponse.builder().notebookInstanceArn(NOTEBOOK).notebookInstanceName("n")
                        .roleArn(ROLE).instanceType("ml.t3.medium").notebookInstanceStatus("InService").rootAccess(access).build());
    }

    private List<ScopePayload> collectInOrder() {
        List<ScopePayload> scopes = new ArrayList<>();
        service.collectSageMaker(client, iam, ACCOUNT, "us-east-1", scopes);
        return scopes;
    }

    private Map<String, ScopePayload> collect() {
        return collectInOrder().stream().collect(Collectors.toMap(ScopePayload::family, scope -> scope));
    }

    private static ArtifactObservation artifact(Map<String, ScopePayload> scopes, String family, String id) {
        return scopes.get(family).artifacts().stream().filter(a -> id.equals(a.providerResourceId())).findFirst().orElseThrow();
    }
}
