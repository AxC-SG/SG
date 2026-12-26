package com.prototype.vulnwatch.aisecurity.aws;

import static com.prototype.vulnwatch.aisecurity.aws.AwsBedrockDiscoveryService.direct;

import com.prototype.vulnwatch.aisecurity.aws.AwsBedrockDiscoveryService.RoleReference;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.RelationshipObservation;
import com.prototype.vulnwatch.aisecurity.service.AiGridProviderCallCounter;
import com.prototype.vulnwatch.aisecurity.service.AiGridRelationshipSemantics;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityDigestService;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.document.Document;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.services.bedrockagentcorecontrol.BedrockAgentCoreControlClient;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.AuthorizerConfiguration;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetAgentRuntimeRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetAgentRuntimeResponse;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetGatewayRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetGatewayResponse;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetGatewayTargetRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetHarnessRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.Harness;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.HarnessBedrockModelConfig;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.HarnessModelConfiguration;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.HarnessRemoteMcpConfig;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.HarnessTool;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListAgentRuntimeEndpointsRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListAgentRuntimeVersionsRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListAgentRuntimesRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListBrowsersRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListCodeInterpretersRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListGatewayTargetsRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListGatewaysRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListHarnessEndpointsRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListHarnessVersionsRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListHarnessesRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListMemoriesRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.NetworkConfiguration;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ResourceNotFoundException;

/**
 * Reads the AgentCore control plane of one region. It never contacts a gateway, target, runtime or MCP server.
 *
 * <p>Each family keeps its own {@link Reading}. A resource that cannot be read is recorded as a failure of its family
 * and the rest is still collected, so one bad resource never hides another family. Prompt text, environment variable
 * values, request header values and full URLs are never put in an observation.</p>
 */
final class AwsAgentCoreReader {
    private final BedrockAgentCoreControlClient client;
    private final String accountId;
    private final String region;

    AwsAgentCoreReader(BedrockAgentCoreControlClient client, String accountId, String region) {
        this.client = client;
        this.accountId = accountId;
        this.region = region;
    }

    // ── Gateways ────────────────────────────────────────────────────────────────────────────────

    /** Gateways in one family; their targets, MCP servers and Lambda functions in the other. */
    Gateways gateways(AwsLambdaUrlReader lambdaUrls) {
        Reading gateways = new Reading();
        Reading targets = new Reading();
        boolean listed = gateways.pages("bedrock-agentcore:ListGateways",
                token -> client.listGateways(ListGatewaysRequest.builder().nextToken(token).build()),
                page -> page.nextToken(), page -> page.items().forEach(summary -> {
                    GetGatewayResponse gateway = gateways.get("bedrock-agentcore:GetGateway", () -> client.getGateway(
                            GetGatewayRequest.builder().gatewayIdentifier(summary.gatewayId()).build()));
                    String gatewayId = gateway == null || gateway.gatewayArn() == null
                            ? gatewayArn(summary.gatewayId()) : gateway.gatewayArn();
                    Map<String, Object> attributes = new LinkedHashMap<>();
                    attributes.put("status", gateway == null ? summary.statusAsString() : gateway.statusAsString());
                    if (gateway != null) {
                        attributes.put("protocol", gateway.protocolTypeAsString());
                        attributes.put("inboundAuthType", gateway.authorizerTypeAsString());
                        attributes.put("policyEngineMode", gatewayPolicyMode(gateway));
                        attributes.put("endpointHost", httpsAuthority(gateway.gatewayUrl()));
                    }
                    String name = gateway == null ? summary.name() : gateway.name();
                    gateways.artifact(gatewayId, "MCP_GATEWAY", "AWS_AGENTCORE_GATEWAY",
                            name == null ? summary.gatewayId() : name, attributes);
                    targets(summary.gatewayId(), gatewayId, targets, lambdaUrls);
                }));
        // Without every gateway, the targets of the missing ones would look deleted.
        if (!listed) targets.failures.addAll(gateways.failures.stream()
                .filter(failure -> "bedrock-agentcore:ListGateways".equals(failure.action())).toList());
        return new Gateways(gateways, targets);
    }

    private void targets(String gatewayId, String gatewayArn, Reading targets, AwsLambdaUrlReader lambdaUrls) {
        targets.pages("bedrock-agentcore:ListGatewayTargets",
                token -> client.listGatewayTargets(ListGatewayTargetsRequest.builder()
                        .gatewayIdentifier(gatewayId).nextToken(token).build()),
                page -> page.nextToken(), page -> page.items().forEach(summary -> {
                    var target = targets.get("bedrock-agentcore:GetGatewayTarget", () -> client.getGatewayTarget(
                            GetGatewayTargetRequest.builder().gatewayIdentifier(gatewayId)
                                    .targetId(summary.targetId()).build()));
                    if (target == null) return;
                    String targetId = gatewayArn + "/target/" + target.targetId();
                    Map<String, Object> attributes = new LinkedHashMap<>();
                    attributes.put("status", target.statusAsString());
                    attributes.put("configurationSubtype", targetSubtype(target.targetConfiguration()));
                    attributes.put("lastSynchronizedAt", target.lastSynchronizedAt() == null
                            ? null : target.lastSynchronizedAt().toString());
                    attributes.put("outboundAuthType", target.hasCredentialProviderConfigurations()
                            ? target.credentialProviderConfigurations().stream().findFirst()
                            .map(value -> value.credentialProviderTypeAsString()).orElse("UNKNOWN") : "NONE");
                    targets.artifact(targetId, "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET",
                            target.name() == null ? target.targetId() : target.name(), attributes);
                    targets.link(gatewayArn, targetId, "CONTAINS_MCP_TARGET", "AgentCore GetGatewayTarget", "gatewayArn");
                    var mcp = target.targetConfiguration() == null ? null : target.targetConfiguration().mcp();
                    String endpoint = mcp == null || mcp.mcpServer() == null ? null : httpsAuthority(mcp.mcpServer().endpoint());
                    if (endpoint != null) {
                        String serverId = targetId + "/mcp-server/" + sha256(endpoint).substring(0, 24);
                        targets.artifact(serverId, "MCP_SERVER", "AWS_AGENTCORE_MCP_SERVER", endpoint,
                                Map.of("endpointHost", endpoint, "endpointExposure", "EXTERNAL_ENDPOINT"));
                        targets.link(targetId, serverId, "ROUTES_TO", "AgentCore GetGatewayTarget",
                                "targetConfiguration.mcp.mcpServer.endpoint");
                    }
                    String lambdaArn = mcp == null || mcp.lambda() == null ? null : mcp.lambda().lambdaArn();
                    if (hasText(lambdaArn)) {
                        // Kept in this family, so the function lives and dies with the target that calls it.
                        AwsLambdaUrlReader.Result url = lambdaUrls.read(lambdaArn);
                        if (url.failure() != null) targets.unreadLambdas.add(url.failure());
                        targets.artifact(lambdaArn, "SUPPORTING_RESOURCE", "AWS_LAMBDA_FUNCTION",
                                AwsLambdaUrlReader.functionName(lambdaArn), url.attributes(lambdaArn));
                        targets.link(targetId, lambdaArn, "IMPLEMENTED_BY", "AgentCore GetGatewayTarget",
                                "targetConfiguration.mcp.lambda.lambdaArn");
                    }
                }));
    }

    /** The kind of tool behind a target: the MCP target type, or HTTP or INFERENCE for the other target families. */
    static String targetSubtype(software.amazon.awssdk.services.bedrockagentcorecontrol.model.TargetConfiguration target) {
        Object type = target == null ? null : target.mcp() != null ? target.mcp().type() : target.type();
        return type == null || "UNKNOWN_TO_SDK_VERSION".equals(type.toString()) ? "UNKNOWN" : type.toString();
    }

    /** NONE means no policy engine is attached; an attached engine with no mode is UNKNOWN. */
    static String gatewayPolicyMode(GetGatewayResponse gateway) {
        if (gateway.policyEngineConfiguration() == null) return "NONE";
        String mode = gateway.policyEngineConfiguration().modeAsString();
        return mode == null || mode.isBlank() ? "UNKNOWN" : mode;
    }

    // ── Harnesses ───────────────────────────────────────────────────────────────────────────────

    /** Harnesses with their versions, endpoints, tools and MCP servers. {@code digest} keeps the prompt text out. */
    Harnesses harnesses(Function<String, AiSecurityDigestService.Digest> digest) {
        Reading reading = new Reading();
        Set<String> ownedRuntimes = new HashSet<>();
        reading.pages("bedrock-agentcore:ListHarnesses",
                token -> client.listHarnesses(ListHarnessesRequest.builder().nextToken(token).build()),
                page -> page.nextToken(), page -> page.harnesses().forEach(summary -> {
                    var detail = reading.get("bedrock-agentcore:GetHarness", () -> client.getHarness(
                            GetHarnessRequest.builder().harnessId(summary.harnessId()).build()));
                    String harnessArn = summary.arn();
                    Map<String, Object> attributes = new LinkedHashMap<>();
                    attributes.put("harnessId", summary.harnessId());
                    attributes.put("status", summary.statusAsString());
                    attributes.put("version", summary.harnessVersion());
                    if (detail != null && detail.harness() != null) {
                        harness(detail.harness(), harnessArn, attributes, reading, ownedRuntimes, digest);
                    }
                    reading.artifact(harnessArn, "AI_AGENT", "AWS_AGENTCORE_HARNESS",
                            safeValue(summary.harnessName()), attributes);
                    harnessVersions(summary.harnessId(), harnessArn, reading);
                    harnessEndpoints(summary.harnessId(), harnessArn, reading);
                }));
        return new Harnesses(reading, Set.copyOf(ownedRuntimes));
    }

    private void harness(Harness harness, String harnessArn, Map<String, Object> attributes, Reading reading,
                         Set<String> ownedRuntimes, Function<String, AiSecurityDigestService.Digest> digest) {
        attributes.put("status", harness.statusAsString());
        attributes.put("executionRoleArn", safeValue(harness.executionRoleArn()));
        attributes.put("inboundAuthType", inboundAuthType(harness.authorizerConfiguration()));
        attributes.put("environmentVariableCount", harness.environmentVariables().size());
        attributes.put("codeExecutionEnabled", codeExecutionEnabled(harness));
        model(harness.model(), harnessArn, attributes, reading);
        if (hasText(harness.executionRoleArn())) {
            reading.roleReferences.add(new RoleReference(harnessArn, harness.executionRoleArn(), "ASSUMES_ROLE",
                    "GetHarness", "executionRoleArn"));
        }
        var runtime = harness.environment() == null ? null : harness.environment().agentCoreRuntimeEnvironment();
        if (runtime != null) {
            attributes.put("networkMode", networkMode(runtime.networkConfiguration()));
            if (hasText(runtime.agentRuntimeArn())) {
                ownedRuntimes.add(runtime.agentRuntimeArn());
                reading.link(harnessArn, runtime.agentRuntimeArn(), "HAS_COMPONENT", "GetHarness",
                        "environment.agentCoreRuntimeEnvironment.agentRuntimeArn");
            }
        }
        var memory = harness.memory();
        String memoryArn = memory == null ? null
                : memory.agentCoreMemoryConfiguration() != null ? memory.agentCoreMemoryConfiguration().arn()
                : memory.managedMemoryConfiguration() != null ? memory.managedMemoryConfiguration().arn() : null;
        if (hasText(memoryArn)) reading.link(harnessArn, memoryArn, "HAS_COMPONENT", "GetHarness", "memory");
        String prompt = harness.systemPrompt().stream().map(block -> safeValue(block.text())).collect(Collectors.joining("\n"));
        if (hasText(prompt)) {
            AiSecurityDigestService.Digest value = digest.apply(prompt);
            String promptId = harnessArn + "/prompt/system";
            reading.artifact(promptId, "AI_PROMPT", "AWS_AGENTCORE_HARNESS_PROMPT", "Harness system prompt", Map.of(
                    "promptType", "SYSTEM", "promptDigest", value.value(), "digestAlgorithm", value.algorithm(),
                    "digestKeyVersion", value.keyVersion(), "promptLength", prompt.length(), "bodyStored", false));
            reading.link(harnessArn, promptId, "USES_PROMPT", "GetHarness", "systemPrompt");
        }
        for (HarnessTool tool : harness.tools()) tool(tool, harnessArn, reading);
    }

    /**
     * AWS documents Bedrock guardrails only for the default {@code converse_stream} format, so any other format or
     * model provider leaves the guardrail unstated and the rule not assessed. No model means the Bedrock default.
     */
    private void model(HarnessModelConfiguration model, String harnessArn, Map<String, Object> attributes, Reading reading) {
        HarnessBedrockModelConfig bedrock = model == null ? null : model.bedrockModelConfig();
        if (model == null) {
            attributes.put("modelProvider", "BEDROCK");
            attributes.put("guardrailAttached", false);
        } else if (bedrock != null) {
            attributes.put("modelProvider", "BEDROCK");
            attributes.put("foundationModel", bedrock.modelId());
            if (hasText(bedrock.modelId())) reading.models.add(new ModelReference(harnessArn, bedrock.modelId()));
            if (bedrock.apiFormatAsString() == null || "converse_stream".equals(bedrock.apiFormatAsString())) {
                Map<String, Document> guardrail = map(map(bedrock.additionalParams()).get("guardrailConfig"));
                String identifier = text(guardrail.get("guardrailIdentifier"));
                attributes.put("guardrailAttached", hasText(identifier));
                if (hasText(identifier)) {
                    attributes.put("guardrailId", identifier);
                    attributes.put("guardrailVersion", safeValue(text(guardrail.get("guardrailVersion"))));
                    reading.link(harnessArn, identifier.startsWith("arn:") ? identifier : arn("guardrail/" + identifier),
                            "USES_GUARDRAIL", "GetHarness", "model.bedrockModelConfig.additionalParams.guardrailConfig");
                }
            }
        } else if (model.openAiModelConfig() != null) {
            attributes.put("modelProvider", "OPENAI");
            attributes.put("foundationModel", model.openAiModelConfig().modelId());
        } else if (model.geminiModelConfig() != null) {
            attributes.put("modelProvider", "GEMINI");
            attributes.put("foundationModel", model.geminiModelConfig().modelId());
        } else if (model.liteLlmModelConfig() != null) {
            attributes.put("modelProvider", "LITELLM");
            attributes.put("foundationModel", model.liteLlmModelConfig().modelId());
        } else {
            attributes.put("modelProvider", "UNKNOWN");
        }
    }

    private void tool(HarnessTool tool, String harnessArn, Reading reading) {
        var config = tool.config();
        if (config == null) return;
        if (config.agentCoreGateway() != null && hasText(config.agentCoreGateway().gatewayArn())) {
            reading.link(harnessArn, config.agentCoreGateway().gatewayArn(), "CONNECTS_TO_MCP", "GetHarness",
                    "tools.config.agentCoreGateway.gatewayArn");
        }
        // Without an ARN the harness uses the tool AWS provides, which is not a resource in the account.
        if (config.agentCoreBrowser() != null && hasText(config.agentCoreBrowser().browserArn())) {
            reading.link(harnessArn, config.agentCoreBrowser().browserArn(), "USES_TOOL", "GetHarness",
                    "tools.config.agentCoreBrowser.browserArn");
        }
        if (config.agentCoreCodeInterpreter() != null && hasText(config.agentCoreCodeInterpreter().codeInterpreterArn())) {
            reading.link(harnessArn, config.agentCoreCodeInterpreter().codeInterpreterArn(), "USES_TOOL", "GetHarness",
                    "tools.config.agentCoreCodeInterpreter.codeInterpreterArn");
        }
        HarnessRemoteMcpConfig mcp = config.remoteMcp();
        if (mcp == null) return;
        String host = httpsAuthority(mcp.url());
        String key = hasText(tool.name()) ? tool.name() : sha256(safeValue(mcp.url())).substring(0, 24);
        String serverId = harnessArn + "/mcp-server/" + key;
        Map<String, Object> attributes = new LinkedHashMap<>();
        if (host != null) attributes.put("endpointHost", host);
        attributes.put("endpointExposure", "EXTERNAL_ENDPOINT");
        attributes.put("outboundAuthType", outboundAuthType(mcp));
        reading.artifact(serverId, "MCP_SERVER", "AWS_AGENTCORE_HARNESS_MCP_SERVER", host == null ? key : host, attributes);
        reading.link(harnessArn, serverId, "CONNECTS_TO_MCP", "GetHarness", "tools.config.remoteMcp.url");
    }

    /**
     * NONE only when nothing the harness sends could be a credential. A header or a query string may carry one, so
     * either makes the login unknown unless a header names a credential kept in AgentCore Identity.
     */
    static String outboundAuthType(HarnessRemoteMcpConfig mcp) {
        if (mcp.outboundAuth() != null && mcp.outboundAuth().awsIam() != null) return "AWS_IAM";
        if (mcp.headers().values().stream().anyMatch(value -> value != null && value.contains("apikeycredentialprovider/"))) {
            return "API_KEY";
        }
        boolean unknownAuth = mcp.outboundAuth() != null && mcp.outboundAuth().none() == null;
        return unknownAuth || !mcp.headers().isEmpty() || safeValue(mcp.url()).contains("?") ? "UNKNOWN" : "NONE";
    }

    /**
     * True when the model may choose a tool that runs code: the built-in shell, which every harness has unless
     * {@code allowedTools} leaves it out, or a configured code interpreter.
     */
    static boolean codeExecutionEnabled(Harness harness) {
        List<String> allowed = harness.allowedTools().isEmpty() ? List.of("*") : harness.allowedTools();
        if (allowed.stream().anyMatch(entry -> "*".equals(entry) || "@builtin".equals(entry)
                || glob(entry.startsWith("@builtin/") ? entry.substring("@builtin/".length()) : entry, "shell"))) return true;
        return harness.tools().stream()
                .filter(tool -> tool.config() != null && tool.config().agentCoreCodeInterpreter() != null
                        || "agentcore_code_interpreter".equals(tool.typeAsString()))
                .anyMatch(tool -> tool.name() == null || allowed.stream().filter(entry -> entry.startsWith("@"))
                        .anyMatch(entry -> glob(entry.substring(1).split("/", 2)[0], tool.name())));
    }

    private static boolean glob(String pattern, String value) {
        return Pattern.matches(java.util.Arrays.stream(pattern.split("\\*", -1)).map(Pattern::quote)
                .collect(Collectors.joining(".*")), value);
    }

    private void harnessVersions(String harnessId, String harnessArn, Reading reading) {
        reading.pages("bedrock-agentcore:ListHarnessVersions",
                token -> client.listHarnessVersions(ListHarnessVersionsRequest.builder()
                        .harnessId(harnessId).nextToken(token).build()),
                page -> page.nextToken(), page -> page.harnessVersions().forEach(version -> {
                    String versionId = harnessArn + "/version/" + version.harnessVersion();
                    Map<String, Object> attributes = new LinkedHashMap<>();
                    attributes.put("version", version.harnessVersion());
                    attributes.put("status", version.statusAsString());
                    if (version.createdAt() != null) attributes.put("createdAt", version.createdAt().toString());
                    reading.artifact(versionId, "AI_AGENT_VERSION", "AWS_AGENTCORE_HARNESS_VERSION",
                            safeValue(version.harnessName()) + " v" + version.harnessVersion(), attributes);
                    reading.link(versionId, harnessArn, "VERSION_OF", "ListHarnessVersions", "harnessId");
                }));
    }

    private void harnessEndpoints(String harnessId, String harnessArn, Reading reading) {
        reading.pages("bedrock-agentcore:ListHarnessEndpoints",
                token -> client.listHarnessEndpoints(ListHarnessEndpointsRequest.builder()
                        .harnessId(harnessId).nextToken(token).build()),
                page -> page.nextToken(), page -> page.endpoints().forEach(endpoint -> {
                    String endpointId = hasText(endpoint.arn()) ? endpoint.arn()
                            : harnessArn + "/endpoint/" + endpoint.endpointName();
                    reading.artifact(endpointId, "AI_COMPONENT", "AWS_AGENTCORE_HARNESS_ENDPOINT",
                            safeValue(endpoint.endpointName()), Map.of(
                                    "liveVersion", safeValue(endpoint.liveVersion()),
                                    "targetVersion", safeValue(endpoint.targetVersion()),
                                    "status", safeValue(endpoint.statusAsString()), "deployedArtifact", true));
                    reading.link(harnessArn, endpointId, "HAS_DEPLOYMENT", "ListHarnessEndpoints", "harnessId");
                    if (hasText(endpoint.liveVersion())) {
                        reading.link(endpointId, harnessArn + "/version/" + endpoint.liveVersion(), "SERVES_VERSION",
                                "ListHarnessEndpoints", "liveVersion");
                    }
                }));
    }

    // ── Runtimes ────────────────────────────────────────────────────────────────────────────────

    /**
     * Runtimes with their versions and endpoints. A runtime in {@code harnessRuntimes} is the environment of a harness,
     * so it is kept as that agent's component and never counted as an agent of its own.
     */
    Reading runtimes(Set<String> harnessRuntimes) {
        Reading reading = new Reading();
        reading.pages("bedrock-agentcore:ListAgentRuntimes",
                token -> client.listAgentRuntimes(ListAgentRuntimesRequest.builder().nextToken(token).build()),
                page -> page.nextToken(), page -> page.agentRuntimes().forEach(runtime -> {
                    boolean stableRuntimeArn = hasText(runtime.agentRuntimeArn());
                    String runtimeId = stableRuntimeArn
                            ? runtime.agentRuntimeArn() : arn("runtime/" + runtime.agentRuntimeId());
                    int relationshipStart = reading.relationships.size();
                    GetAgentRuntimeResponse detail = reading.get("bedrock-agentcore:GetAgentRuntime", () ->
                            client.getAgentRuntime(GetAgentRuntimeRequest.builder()
                                    .agentRuntimeId(runtime.agentRuntimeId()).build()));
                    Map<String, Object> attributes = new LinkedHashMap<>();
                    attributes.put("providerNativeId", safeValue(runtime.agentRuntimeId()));
                    attributes.put("version", safeValue(runtime.agentRuntimeVersion()));
                    attributes.put("status", safeValue(runtime.statusAsString()));
                    attributes.put("deployedArtifact", true);
                    attributes.put("stableRuntimeArnObserved", stableRuntimeArn);
                    attributes.put("authoritativeWorkloadBoundaryObserved", true);
                    if (detail != null) runtimeDetail(detail, runtimeId, attributes, reading);
                    runtimeVersions(runtime.agentRuntimeId(), runtimeId, reading);
                    runtimeEndpoints(runtime.agentRuntimeId(), runtimeId, reading);
                    if (detail != null) {
                        boolean stableMembership = hasText(detail.roleArn()) || reading.relationships
                                .subList(relationshipStart, reading.relationships.size()).stream()
                                .anyMatch(edge -> runtimeId.equals(edge.sourceProviderResourceId())
                                        && AiGridRelationshipSemantics.SYSTEM_MEMBERSHIP_RELATIONSHIPS
                                        .contains(edge.relationshipType()));
                        boolean harnessOwned = harnessRuntimes.contains(runtimeId);
                        attributes.put("stableMembershipObserved", stableMembership);
                        attributes.put("managedByHarness", harnessOwned);
                        attributes.put("agentCoreRootQualified", stableRuntimeArn && stableMembership && !harnessOwned);
                    }
                    reading.artifact(runtimeId, "AI_COMPONENT", "AWS_AGENTCORE_RUNTIME",
                            safeValue(runtime.agentRuntimeName()), attributes);
                }));
        return reading;
    }

    private void runtimeDetail(GetAgentRuntimeResponse detail, String runtimeId, Map<String, Object> attributes,
                               Reading reading) {
        attributes.put("inboundAuthType", inboundAuthType(detail.authorizerConfiguration()));
        attributes.put("networkMode", networkMode(detail.networkConfiguration()));
        attributes.put("environmentVariableCount", detail.environmentVariables().size());
        if (detail.protocolConfiguration() != null) {
            attributes.put("protocol", detail.protocolConfiguration().serverProtocolAsString());
        }
        if (hasText(detail.roleArn())) {
            reading.roleReferences.add(new RoleReference(runtimeId, detail.roleArn(), "ASSUMES_ROLE",
                    "GetAgentRuntime", "roleArn"));
        }
        String identityArn = detail.workloadIdentityDetails() == null
                ? null : detail.workloadIdentityDetails().workloadIdentityArn();
        if (hasText(identityArn)) {
            reading.artifact(identityArn, "SUPPORTING_RESOURCE", "AWS_AGENTCORE_WORKLOAD_IDENTITY", identityArn,
                    Map.of("providerNativeId", identityArn));
            reading.link(runtimeId, identityArn, "USES_EXECUTION_ROLE", "GetAgentRuntime",
                    "workloadIdentityDetails.workloadIdentityArn");
        }
    }

    private void runtimeVersions(String nativeId, String runtimeId, Reading reading) {
        reading.pages("bedrock-agentcore:ListAgentRuntimeVersions",
                token -> client.listAgentRuntimeVersions(ListAgentRuntimeVersionsRequest.builder()
                        .agentRuntimeId(nativeId).nextToken(token).build()),
                page -> page.nextToken(), page -> page.agentRuntimes().forEach(version -> {
                    String versionId = runtimeId + "/version/" + version.agentRuntimeVersion();
                    reading.artifact(versionId, "AI_COMPONENT", "AWS_AGENTCORE_RUNTIME_VERSION",
                            safeValue(version.agentRuntimeName()), Map.of(
                                    "providerNativeId", safeValue(version.agentRuntimeId()),
                                    "version", safeValue(version.agentRuntimeVersion()),
                                    "status", safeValue(version.statusAsString()), "deployedArtifact", true));
                    reading.relationships.add(new RelationshipObservation(versionId, runtimeId, "VERSION_OF",
                            Map.of("confidence", "DIRECT", "sourceApi", "ListAgentRuntimeVersions")));
                }));
    }

    private void runtimeEndpoints(String nativeId, String runtimeId, Reading reading) {
        reading.pages("bedrock-agentcore:ListAgentRuntimeEndpoints",
                token -> client.listAgentRuntimeEndpoints(ListAgentRuntimeEndpointsRequest.builder()
                        .agentRuntimeId(nativeId).nextToken(token).build()),
                page -> page.nextToken(), page -> page.runtimeEndpoints().forEach(endpoint -> {
                    String endpointId = hasText(endpoint.agentRuntimeEndpointArn())
                            ? endpoint.agentRuntimeEndpointArn() : runtimeId + "/endpoint/" + endpoint.id();
                    reading.artifact(endpointId, "AI_COMPONENT", "AWS_AGENTCORE_RUNTIME_ENDPOINT",
                            safeValue(endpoint.name()), Map.of(
                                    "providerNativeId", safeValue(endpoint.id()),
                                    "liveVersion", safeValue(endpoint.liveVersion()),
                                    "targetVersion", safeValue(endpoint.targetVersion()),
                                    "status", safeValue(endpoint.statusAsString()), "deployedArtifact", true));
                    reading.link(runtimeId, endpointId, "HAS_DEPLOYMENT", "ListAgentRuntimeEndpoints", "agentRuntimeArn");
                    if (hasText(endpoint.liveVersion())) {
                        reading.link(endpointId, runtimeId + "/version/" + endpoint.liveVersion(), "SERVES_VERSION",
                                "ListAgentRuntimeEndpoints", "liveVersion");
                    }
                }));
    }

    // ── Tools and memories ──────────────────────────────────────────────────────────────────────

    Reading browsers() {
        Reading reading = new Reading();
        reading.pages("bedrock-agentcore:ListBrowsers",
                token -> client.listBrowsers(ListBrowsersRequest.builder().nextToken(token).build()),
                page -> page.nextToken(), page -> page.browserSummaries().forEach(item -> reading.artifact(
                        item.browserArn(), "AI_TOOL", "AWS_AGENTCORE_BROWSER", safeValue(item.name()), Map.of(
                                "status", safeValue(item.statusAsString()), "browserId", safeValue(item.browserId())))));
        return reading;
    }

    Reading codeInterpreters() {
        Reading reading = new Reading();
        reading.pages("bedrock-agentcore:ListCodeInterpreters",
                token -> client.listCodeInterpreters(ListCodeInterpretersRequest.builder().nextToken(token).build()),
                page -> page.nextToken(), page -> page.codeInterpreterSummaries().forEach(item -> reading.artifact(
                        item.codeInterpreterArn(), "AI_TOOL", "AWS_AGENTCORE_CODE_INTERPRETER", safeValue(item.name()),
                        Map.of("status", safeValue(item.statusAsString()),
                                "codeInterpreterId", safeValue(item.codeInterpreterId())))));
        return reading;
    }

    Reading memories() {
        Reading reading = new Reading();
        reading.pages("bedrock-agentcore:ListMemories",
                token -> client.listMemories(ListMemoriesRequest.builder().nextToken(token).build()),
                page -> page.nextToken(), page -> page.memories().forEach(item -> reading.artifact(
                        item.arn(), "AI_COMPONENT", "AWS_AGENTCORE_MEMORY", item.id(), Map.of(
                                "status", safeValue(item.statusAsString()), "memoryId", safeValue(item.id())))));
        return reading;
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────

    /** Callers log in with AWS IAM unless a JWT authorizer is configured. */
    static String inboundAuthType(AuthorizerConfiguration authorizer) {
        if (authorizer == null) return "AWS_IAM";
        return authorizer.customJWTAuthorizer() == null ? "UNKNOWN" : "CUSTOM_JWT";
    }

    private static String networkMode(NetworkConfiguration network) {
        return network == null || network.networkModeAsString() == null ? "UNKNOWN" : network.networkModeAsString();
    }

    private static Map<String, Document> map(Document document) {
        return document != null && document.isMap() ? document.asMap() : Map.of();
    }

    private static String text(Document document) {
        return document != null && document.isString() ? document.asString() : null;
    }

    /** Returns only a normalized HTTPS authority; malicious URLs are inert and never fetched. */
    static String httpsAuthority(String value) {
        if (value == null || value.isBlank() || value.length() > 2_048) return null;
        try {
            URI uri = URI.create(value.trim());
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null) return null;
            return uri.getHost().toLowerCase(Locale.ROOT) + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private String gatewayArn(String gatewayId) {
        return "arn:aws:bedrock-agentcore:" + region + ":" + accountId + ":gateway/" + gatewayId;
    }

    private String arn(String resource) {
        return "arn:aws:bedrock:" + region + ":" + accountId + ":" + resource;
    }

    private static String sha256(String value) {
        try {
            return java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException("Unable to hash an AgentCore endpoint", ex);
        }
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String safeValue(String value) {
        return value == null ? "" : value;
    }

    /** What was read for one resource family, and what could not be. */
    static final class Reading {
        private final List<ArtifactObservation> artifacts = new ArrayList<>();
        private final List<RelationshipObservation> relationships = new ArrayList<>();
        private final List<RoleReference> roleReferences = new ArrayList<>();
        private final List<ModelReference> models = new ArrayList<>();
        private final List<Failure> failures = new ArrayList<>();
        private final List<RuntimeException> unreadLambdas = new ArrayList<>();
        private final Set<String> succeeded = new HashSet<>();

        List<ArtifactObservation> artifacts() { return artifacts; }
        List<RelationshipObservation> relationships() { return relationships; }
        List<RoleReference> roleReferences() { return roleReferences; }
        List<ModelReference> models() { return models; }
        List<Failure> failures() { return failures; }
        /** Functions whose URL could not be read. They keep their links and only their own login stays unknown. */
        List<RuntimeException> unreadLambdas() { return unreadLambdas; }

        /** Actions that were refused every time, so the permission is missing rather than one resource being closed. */
        List<String> deniedActions() {
            return failures.stream().filter(Failure::denied).map(Failure::action)
                    .filter(action -> !succeeded.contains(action)).distinct().toList();
        }

        /** AWS was slow or unavailable, so what is missing may well exist. */
        boolean interrupted() {
            return failures.stream().map(Failure::cause).anyMatch(cause -> cause instanceof SdkClientException
                    || cause instanceof AwsServiceException aws && (aws.isThrottlingException() || aws.statusCode() >= 500));
        }

        private void artifact(String id, String type, String nativeKind, String name, Map<String, Object> attributes) {
            artifacts.add(new ArtifactObservation(id, type, nativeKind, name, attributes));
        }

        private void link(String source, String target, String type, String sourceApi, String field) {
            relationships.add(direct(source, target, type, sourceApi, field));
        }

        /** Null when the resource could not be read, or was deleted after it was listed. */
        private <T> T get(String action, Supplier<T> call) {
            try {
                T value = call.get();
                succeeded.add(action);
                return value;
            } catch (AiGridProviderCallCounter.ProviderCallBudgetExceededException ex) {
                throw ex;
            } catch (ResourceNotFoundException ex) {
                return null;
            } catch (RuntimeException ex) {
                failures.add(new Failure(action, ex));
                return null;
            }
        }

        /** Returns false when a page could not be read, so the list is not known to be whole. */
        private <P> boolean pages(String action, Function<String, P> call, Function<P, String> next,
                                  java.util.function.Consumer<P> each) {
            String token = null;
            do {
                String current = token;
                int before = failures.size();
                P page = get(action, () -> call.apply(current));
                if (page == null) return failures.size() == before;
                each.accept(page);
                token = next.apply(page);
            } while (hasText(token));
            return true;
        }
    }

    record Failure(String action, RuntimeException cause) {
        boolean denied() {
            if (!(cause instanceof AwsServiceException aws)) return false;
            String code = aws.awsErrorDetails() == null ? "" : safeValue(aws.awsErrorDetails().errorCode());
            return code.toLowerCase(Locale.ROOT).startsWith("accessdenied");
        }
    }

    record ModelReference(String agentArn, String modelId) { }

    record Gateways(Reading gateways, Reading targets) { }

    record Harnesses(Reading reading, Set<String> runtimeArns) { }
}
