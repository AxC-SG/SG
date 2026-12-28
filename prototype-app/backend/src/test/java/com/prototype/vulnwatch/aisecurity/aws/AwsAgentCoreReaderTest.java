package com.prototype.vulnwatch.aisecurity.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.aws.AwsBedrockDiscoveryService.ScopePayload;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.RelationshipObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityDigestService;
import com.prototype.vulnwatch.domain.Tenant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.core.document.Document;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.services.bedrock.BedrockClient;
import software.amazon.awssdk.services.bedrockagentcorecontrol.BedrockAgentCoreControlClient;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.*;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.iam.model.GetRoleRequest;
import software.amazon.awssdk.services.iam.model.GetRoleResponse;
import software.amazon.awssdk.services.iam.model.ListAttachedRolePoliciesRequest;
import software.amazon.awssdk.services.iam.model.ListAttachedRolePoliciesResponse;
import software.amazon.awssdk.services.iam.model.ListRolePoliciesRequest;
import software.amazon.awssdk.services.iam.model.ListRolePoliciesResponse;
import software.amazon.awssdk.services.iam.model.Role;
import software.amazon.awssdk.services.lambda.LambdaClient;
import software.amazon.awssdk.services.lambda.model.GetFunctionUrlConfigRequest;
import software.amazon.awssdk.services.lambda.model.GetFunctionUrlConfigResponse;
import software.amazon.awssdk.services.lambda.model.LambdaException;

/** Reads AgentCore through mocked AWS clients. The API shapes are AWS's; the values are made up. */
class AwsAgentCoreReaderTest {
    private static final String ACCOUNT = "111122223333";
    private static final String CORE = "arn:aws:bedrock-agentcore:us-east-1:" + ACCOUNT + ":";
    private static final String HARNESS = CORE + "harness/helper-1";
    private static final String OWNED = CORE + "runtime/helper_env-1";
    private static final String CODE = CORE + "runtime/research-1";
    private static final String ROLE = "arn:aws:iam::" + ACCOUNT + ":role/agent";
    private static final String GATEWAY = CORE + "gateway/tools-1";
    private static final String FUNCTION = "arn:aws:lambda:us-east-1:" + ACCOUNT + ":function:lookup";

    private final AwsBedrockDiscoveryService service = new AwsBedrockDiscoveryService(
            null, null, null, new ObjectMapper(), null, null, null, null, null, null,
            new AiSecurityDigestService("01234567890123456789012345678901", "v1", "", ""), false, 10_000);
    private final BedrockAgentCoreControlClient core = mock(BedrockAgentCoreControlClient.class);
    private final LambdaClient lambda = mock(LambdaClient.class);
    private RuntimeException deniedUrls;

    @BeforeEach
    void anEmptyAccount() {
        when(core.listGateways(any(ListGatewaysRequest.class))).thenReturn(ListGatewaysResponse.builder().build());
        when(core.listGatewayTargets(any(ListGatewayTargetsRequest.class))).thenReturn(ListGatewayTargetsResponse.builder().build());
        when(core.listHarnesses(any(ListHarnessesRequest.class))).thenReturn(ListHarnessesResponse.builder().build());
        when(core.listHarnessVersions(any(ListHarnessVersionsRequest.class))).thenReturn(ListHarnessVersionsResponse.builder().build());
        when(core.listHarnessEndpoints(any(ListHarnessEndpointsRequest.class))).thenReturn(ListHarnessEndpointsResponse.builder().build());
        when(core.listAgentRuntimes(any(ListAgentRuntimesRequest.class))).thenReturn(ListAgentRuntimesResponse.builder().build());
        when(core.listAgentRuntimeVersions(any(ListAgentRuntimeVersionsRequest.class))).thenReturn(ListAgentRuntimeVersionsResponse.builder().build());
        when(core.listAgentRuntimeEndpoints(any(ListAgentRuntimeEndpointsRequest.class))).thenReturn(ListAgentRuntimeEndpointsResponse.builder().build());
        when(core.listBrowsers(any(ListBrowsersRequest.class))).thenReturn(ListBrowsersResponse.builder().build());
        when(core.listCodeInterpreters(any(ListCodeInterpretersRequest.class))).thenReturn(ListCodeInterpretersResponse.builder().build());
        when(core.listMemories(any(ListMemoriesRequest.class))).thenReturn(ListMemoriesResponse.builder().build());
    }

    @Test
    void aHarnessIsReadWithItsLinksAndNoSecretIsKept() {
        harness(fullHarness());
        when(core.listHarnessVersions(any(ListHarnessVersionsRequest.class))).thenReturn(ListHarnessVersionsResponse.builder()
                .harnessVersions(HarnessVersionSummary.builder().harnessName("helper").harnessVersion("2").status("READY").build()).build());
        when(core.listHarnessEndpoints(any(ListHarnessEndpointsRequest.class))).thenReturn(ListHarnessEndpointsResponse.builder()
                .endpoints(HarnessEndpoint.builder().endpointName("DEFAULT").arn(HARNESS + "/endpoint/DEFAULT").status("READY")
                        .liveVersion("2").build()).build());

        List<ScopePayload> scopes = collect();
        ScopePayload scope = scope(scopes, "AWS_AGENTCORE_HARNESSES");

        assertEquals(ScopeStatus.COMPLETE, scope.status());
        assertEquals("AWS_AGENTCORE_HARNESSES", scopes.get(scopes.size() - 1).family(), "Links need their targets stored first");
        Map<String, Object> settings = artifact(scope, HARNESS).attributes();
        assertEquals("AWS_IAM", settings.get("inboundAuthType"));
        assertEquals("PUBLIC", settings.get("networkMode"));
        assertEquals(1, settings.get("environmentVariableCount"));
        assertEquals(true, settings.get("guardrailAttached"));
        assertEquals("gr1", settings.get("guardrailId"));
        assertEquals("amazon.nova-pro-v1:0", settings.get("foundationModel"));
        assertEquals("BEDROCK", settings.get("modelProvider"));
        assertEquals(true, settings.get("codeExecutionEnabled"));
        assertEquals(List.of(
                "ASSUMES_ROLE " + ROLE,
                "CONNECTS_TO_MCP " + GATEWAY,
                "CONNECTS_TO_MCP " + HARNESS + "/mcp-server/shipping",
                "HAS_COMPONENT " + CORE + "memory/m1",
                "HAS_COMPONENT " + OWNED,
                "HAS_DEPLOYMENT " + HARNESS + "/endpoint/DEFAULT",
                "USES_GUARDRAIL arn:aws:bedrock:us-east-1:" + ACCOUNT + ":guardrail/gr1",
                "USES_MODEL bedrock:model:us-east-1:amazon.nova-pro-v1:0",
                "USES_PROMPT " + HARNESS + "/prompt/system",
                "USES_TOOL " + CORE + "code-interpreter/c1"), linksFrom(scope, HARNESS));
        assertEquals(List.of("SERVES_VERSION " + HARNESS + "/version/2"), linksFrom(scope, HARNESS + "/endpoint/DEFAULT"));
        Map<String, Object> server = artifact(scope, HARNESS + "/mcp-server/shipping").attributes();
        assertEquals("mcp.shipping.example", server.get("endpointHost"));
        assertEquals("UNKNOWN", server.get("outboundAuthType"), "A plain header may be a credential");
        assertEquals(false, artifact(scope, HARNESS + "/prompt/system").attributes().get("bodyStored"));
        for (String secret : List.of("never reveal", "env-secret", "header-secret", "query-secret", "/private/path")) {
            assertFalse(scopes.toString().contains(secret), secret + " must not be stored");
        }
    }

    @Test
    void aHarnessRuntimeIsNotASecondAgent() {
        harness(fullHarness());
        runtimes(OWNED, CODE);

        ScopePayload scope = scope(collect(), "AWS_AGENTCORE_RUNTIMES");

        assertEquals(true, artifact(scope, OWNED).attributes().get("managedByHarness"));
        assertEquals(false, artifact(scope, OWNED).attributes().get("agentCoreRootQualified"));
        assertEquals(false, artifact(scope, CODE).attributes().get("managedByHarness"));
        assertEquals(true, artifact(scope, CODE).attributes().get("agentCoreRootQualified"));
        assertEquals("CUSTOM_JWT", artifact(scope, CODE).attributes().get("inboundAuthType"));
        assertEquals("VPC", artifact(scope, CODE).attributes().get("networkMode"));
    }

    @Test
    void withoutHarnessPermissionRuntimesAreStillRead() {
        when(core.listHarnesses(any(ListHarnessesRequest.class))).thenThrow(denied());
        runtimes(CODE);

        List<ScopePayload> scopes = collect();

        ScopePayload harnesses = scope(scopes, "AWS_AGENTCORE_HARNESSES");
        assertEquals(ScopeStatus.UNAUTHORIZED, harnesses.status());
        assertTrue(harnesses.diagnostics().get(0).missingPermissions().contains("bedrock-agentcore:ListHarnesses"));
        assertEquals(ScopeStatus.COMPLETE, scope(scopes, "AWS_AGENTCORE_RUNTIMES").status());
    }

    @Test
    void whenAwsDoesNotAnswerForHarnessesNoRuntimeIsCalledAnAgent() {
        when(core.listHarnesses(any(ListHarnessesRequest.class))).thenThrow(SdkClientException.create("timeout"));
        runtimes(OWNED);

        ScopePayload scope = scope(collect(), "AWS_AGENTCORE_RUNTIMES");

        assertEquals(ScopeStatus.PARTIAL, scope.status());
        assertEquals(List.of(), scope.artifacts());
    }

    @Test
    void oneUnreadableResourceNeverHidesTheOthers() {
        when(core.listHarnesses(any(ListHarnessesRequest.class))).thenReturn(ListHarnessesResponse.builder().harnesses(
                summary("helper-1", HARNESS), summary("closed-2", CORE + "harness/closed-2"),
                summary("gone-3", CORE + "harness/gone-3")).build());
        when(core.getHarness(any(GetHarnessRequest.class))).thenAnswer(call -> {
            String id = ((GetHarnessRequest) call.getArgument(0)).harnessId();
            if ("closed-2".equals(id)) throw denied();
            if ("gone-3".equals(id)) throw ResourceNotFoundException.builder().message("gone").build();
            return GetHarnessResponse.builder().harness(fullHarness()).build();
        });

        ScopePayload scope = scope(collect(), "AWS_AGENTCORE_HARNESSES");

        assertEquals(ScopeStatus.PARTIAL, scope.status(), "A closed harness must not retire anything");
        assertTrue(artifact(scope, HARNESS).attributes().containsKey("guardrailAttached"));
        assertFalse(artifact(scope, CORE + "harness/closed-2").attributes().containsKey("guardrailAttached"));
        assertEquals(List.of(), scope.diagnostics().get(0).missingPermissions(), "The permission itself is granted");
    }

    @Test
    void guardrailIsJudgedOnlyWhereAwsSupportsIt() {
        assertEquals(false, settings(builder -> builder.model((HarnessModelConfiguration) null)).get("guardrailAttached"));
        assertEquals(false, settings(builder -> builder.model(bedrock(null, null))).get("guardrailAttached"));
        assertEquals(false, settings(builder -> builder.model(bedrock("converse_stream", null))).get("guardrailAttached"));
        assertNull(settings(builder -> builder.model(bedrock("responses", null))).get("guardrailAttached"));
        Map<String, Object> openAi = settings(builder -> builder.model(HarnessModelConfiguration.builder()
                .openAiModelConfig(HarnessOpenAiModelConfig.builder().modelId("gpt").build()).build()));
        assertNull(openAi.get("guardrailAttached"));
        assertEquals("OPENAI", openAi.get("modelProvider"));
    }

    @Test
    void codeExecutionFollowsTheAllowedTools() {
        HarnessTool interpreter = HarnessTool.builder().name("python").type("agentcore_code_interpreter")
                .config(HarnessToolConfiguration.builder().agentCoreCodeInterpreter(
                        HarnessAgentCoreCodeInterpreterConfig.builder().build()).build()).build();
        for (List<String> allowed : List.of(List.<String>of(), List.of("*"), List.of("shell"), List.of("sh*"),
                List.of("@builtin"), List.of("@builtin/shell"), List.of("@builtin/*"), List.of("@python"), List.of("@python/run"),
                List.of("@*/run"))) {
            assertTrue(AwsAgentCoreReader.codeExecutionEnabled(Harness.builder().allowedTools(allowed).tools(interpreter).build()),
                    allowed.toString());
        }
        for (List<String> allowed : List.of(List.of("file_*"), List.of("@builtin/read"), List.of("@shipping"), List.of("python"))) {
            assertFalse(AwsAgentCoreReader.codeExecutionEnabled(Harness.builder().allowedTools(allowed).tools(interpreter).build()),
                    allowed.toString());
        }
        assertFalse(AwsAgentCoreReader.codeExecutionEnabled(Harness.builder().allowedTools("@python").build()));
    }

    @Test
    void remoteMcpLoginIsNoneOnlyWhenNothingCouldBeACredential() {
        assertEquals("NONE", AwsAgentCoreReader.outboundAuthType(mcp("https://m.example/mcp", Map.of(), null)));
        assertEquals("UNKNOWN", AwsAgentCoreReader.outboundAuthType(mcp("https://m.example/mcp?key=1", Map.of(), null)));
        assertEquals("UNKNOWN", AwsAgentCoreReader.outboundAuthType(mcp("https://m.example/mcp", Map.of("X-Any", "v"), null)));
        assertEquals("API_KEY", AwsAgentCoreReader.outboundAuthType(mcp("https://m.example/mcp", Map.of("Authorization",
                "${arn:aws:bedrock-agentcore:us-east-1:1:token-vault/default/apikeycredentialprovider/k}"), null)));
        assertEquals("AWS_IAM", AwsAgentCoreReader.outboundAuthType(mcp("https://m.example/mcp", Map.of(),
                HarnessRemoteMcpOutboundAuth.builder().awsIam(builder -> { }).build())));
    }

    @Test
    void aGatewayLambdaIsReadWithItsLogin() {
        gatewayWithLambda();
        when(lambda.getFunctionUrlConfig(any(GetFunctionUrlConfigRequest.class)))
                .thenReturn(GetFunctionUrlConfigResponse.builder().authType("NONE").build());

        ScopePayload scope = scope(collect(), "AWS_AGENTCORE_GATEWAY_TARGETS");

        assertEquals(ScopeStatus.COMPLETE, scope.status());
        assertEquals("LAMBDA", artifact(scope, GATEWAY + "/target/t1").attributes().get("configurationSubtype"));
        assertEquals(List.of("IMPLEMENTED_BY " + FUNCTION), linksFrom(scope, GATEWAY + "/target/t1"));
        assertEquals("NONE", artifact(scope, FUNCTION).attributes().get("functionUrlAuthType"));
        assertNull(deniedUrls);
    }

    @Test
    void aDeniedLambdaReadLeavesOnlyTheLoginUnknown() {
        gatewayWithLambda();
        when(lambda.getFunctionUrlConfig(any(GetFunctionUrlConfigRequest.class))).thenThrow(LambdaException.builder()
                .statusCode(403).awsErrorDetails(AwsErrorDetails.builder().errorCode("AccessDeniedException").build()).build());

        ScopePayload scope = scope(collect(), "AWS_AGENTCORE_GATEWAY_TARGETS");

        assertEquals(ScopeStatus.COMPLETE, scope.status());
        assertFalse(artifact(scope, FUNCTION).attributes().containsKey("functionUrlAuthType"));
        assertNotNull(deniedUrls);
        ScopePayload urls = service.lambdaUrlScope(java.util.Set.of(), urlReader(), deniedUrls, List.of("lambda:GetFunctionUrlConfig"));
        assertEquals(ScopeStatus.UNAUTHORIZED, urls.status(), "The rule must say the permission is needed");
    }

    @Test
    void unreadableTargetsDoNotHideTheirGateway() {
        gatewayWithLambda();
        when(core.listGatewayTargets(any(ListGatewayTargetsRequest.class))).thenThrow(denied());

        List<ScopePayload> scopes = collect();

        assertEquals(ScopeStatus.COMPLETE, scope(scopes, "AWS_AGENTCORE_GATEWAYS").status());
        assertEquals(ScopeStatus.UNAUTHORIZED, scope(scopes, "AWS_AGENTCORE_GATEWAY_TARGETS").status());
    }

    // ── Fixtures ────────────────────────────────────────────────────────────────────────────────

    private List<ScopePayload> collect() {
        Tenant tenant = new Tenant();
        org.springframework.test.util.ReflectionTestUtils.setField(tenant, "id", UUID.randomUUID());
        List<ScopePayload> scopes = new ArrayList<>();
        deniedUrls = service.collectAgentCore(tenant, new AwsAgentCoreReader(core, ACCOUNT, "us-east-1"),
                mock(BedrockClient.class), readableIam(), ACCOUNT, "us-east-1", urlReader(), scopes);
        return scopes;
    }

    private AwsLambdaUrlReader urlReader() {
        return new AwsLambdaUrlReader(region -> lambda, ACCOUNT);
    }

    private void harness(Harness harness) {
        when(core.listHarnesses(any(ListHarnessesRequest.class))).thenReturn(ListHarnessesResponse.builder()
                .harnesses(summary("helper-1", HARNESS)).build());
        when(core.getHarness(any(GetHarnessRequest.class))).thenReturn(GetHarnessResponse.builder().harness(harness).build());
    }

    private Map<String, Object> settings(java.util.function.Consumer<Harness.Builder> change) {
        Harness.Builder builder = fullHarness().toBuilder();
        change.accept(builder);
        harness(builder.build());
        return artifact(scope(collect(), "AWS_AGENTCORE_HARNESSES"), HARNESS).attributes();
    }

    private static HarnessSummary summary(String id, String arn) {
        return HarnessSummary.builder().harnessId(id).harnessName(id).arn(arn).status("READY").harnessVersion("2").build();
    }

    private static HarnessModelConfiguration bedrock(String format, String guardrail) {
        HarnessBedrockModelConfig.Builder config = HarnessBedrockModelConfig.builder().modelId("amazon.nova-pro-v1:0").apiFormat(format);
        if (guardrail != null) config.additionalParams(Document.mapBuilder().putDocument("guardrailConfig", Document.mapBuilder()
                .putString("guardrailIdentifier", guardrail).putString("guardrailVersion", "1").build()).build());
        return HarnessModelConfiguration.builder().bedrockModelConfig(config.build()).build();
    }

    private static Harness fullHarness() {
        return Harness.builder().harnessId("helper-1").harnessName("helper").arn(HARNESS).status("READY").harnessVersion("2")
                .executionRoleArn(ROLE).model(bedrock(null, "gr1"))
                .systemPrompt(HarnessSystemContentBlock.builder().text("never reveal the plan").build())
                .environmentVariables(Map.of("KEY", "env-secret"))
                .environment(HarnessEnvironmentProvider.builder().agentCoreRuntimeEnvironment(environment -> environment
                        .agentRuntimeArn(OWNED).networkConfiguration(network -> network.networkMode("PUBLIC"))).build())
                .memory(memory -> memory.managedMemoryConfiguration(managed -> managed.arn(CORE + "memory/m1")))
                .tools(HarnessTool.builder().name("gateway").config(config -> config.agentCoreGateway(gateway -> gateway.gatewayArn(GATEWAY))).build(),
                        HarnessTool.builder().name("python").config(config -> config.agentCoreCodeInterpreter(
                                interpreter -> interpreter.codeInterpreterArn(CORE + "code-interpreter/c1"))).build(),
                        HarnessTool.builder().name("shipping").config(config -> config.remoteMcp(mcp("https://mcp.shipping.example/private/path?k=query-secret",
                                Map.of("X-Token", "header-secret"), null))).build())
                .build();
    }

    private static HarnessRemoteMcpConfig mcp(String url, Map<String, String> headers, HarnessRemoteMcpOutboundAuth auth) {
        return HarnessRemoteMcpConfig.builder().url(url).headers(headers).outboundAuth(auth).build();
    }

    private void runtimes(String... arns) {
        when(core.listAgentRuntimes(any(ListAgentRuntimesRequest.class))).thenReturn(ListAgentRuntimesResponse.builder()
                .agentRuntimes(java.util.Arrays.stream(arns).map(arn -> AgentRuntime.builder().agentRuntimeArn(arn)
                        .agentRuntimeId(arn.substring(arn.lastIndexOf('/') + 1)).agentRuntimeName("runtime").agentRuntimeVersion("1")
                        .status("READY").build()).toList()).build());
        when(core.getAgentRuntime(any(GetAgentRuntimeRequest.class))).thenReturn(GetAgentRuntimeResponse.builder().roleArn(ROLE)
                .networkConfiguration(network -> network.networkMode("VPC"))
                .authorizerConfiguration(AuthorizerConfiguration.builder().customJWTAuthorizer(jwt -> jwt
                        .discoveryUrl("https://idp.example/.well-known/openid-configuration")).build()).build());
    }

    private void gatewayWithLambda() {
        when(core.listGateways(any(ListGatewaysRequest.class))).thenReturn(ListGatewaysResponse.builder()
                .items(GatewaySummary.builder().gatewayId("tools-1").name("tools").status("READY").build()).build());
        when(core.getGateway(any(GetGatewayRequest.class))).thenReturn(GetGatewayResponse.builder().gatewayArn(GATEWAY)
                .name("tools").status("READY").authorizerType("AWS_IAM").build());
        when(core.listGatewayTargets(any(ListGatewayTargetsRequest.class))).thenReturn(ListGatewayTargetsResponse.builder()
                .items(TargetSummary.builder().targetId("t1").build()).build());
        when(core.getGatewayTarget(any(GetGatewayTargetRequest.class))).thenReturn(GetGatewayTargetResponse.builder()
                .targetId("t1").name("lookup").status("READY").targetConfiguration(TargetConfiguration.builder()
                        .mcp(McpTargetConfiguration.builder().lambda(McpLambdaTargetConfiguration.builder().lambdaArn(FUNCTION).build())
                                .build()).build()).build());
    }

    private static BedrockAgentCoreControlException denied() {
        return (BedrockAgentCoreControlException) AccessDeniedException.builder().statusCode(403)
                .awsErrorDetails(AwsErrorDetails.builder().errorCode("AccessDeniedException").build()).build();
    }

    private static IamClient readableIam() {
        IamClient iam = mock(IamClient.class);
        when(iam.listAttachedRolePolicies(any(ListAttachedRolePoliciesRequest.class))).thenReturn(ListAttachedRolePoliciesResponse.builder().build());
        when(iam.listRolePolicies(any(ListRolePoliciesRequest.class))).thenReturn(ListRolePoliciesResponse.builder().isTruncated(false).build());
        when(iam.getRole(any(GetRoleRequest.class))).thenReturn(GetRoleResponse.builder()
                .role(Role.builder().assumeRolePolicyDocument("{\"Statement\":[]}").build()).build());
        return iam;
    }

    private static ScopePayload scope(List<ScopePayload> scopes, String family) {
        return scopes.stream().filter(scope -> family.equals(scope.family())).findFirst().orElseThrow();
    }

    private static ArtifactObservation artifact(ScopePayload scope, String id) {
        return scope.artifacts().stream().filter(artifact -> id.equals(artifact.providerResourceId())).findFirst().orElseThrow();
    }

    private static List<String> linksFrom(ScopePayload scope, String source) {
        return scope.relationships().stream().filter(link -> source.equals(link.sourceProviderResourceId()))
                .map((RelationshipObservation link) -> link.relationshipType() + " " + link.targetProviderResourceId()).sorted().toList();
    }
}
