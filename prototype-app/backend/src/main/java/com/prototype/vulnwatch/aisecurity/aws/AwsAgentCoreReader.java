package com.prototype.vulnwatch.aisecurity.aws;

import static com.prototype.vulnwatch.aisecurity.aws.AwsBedrockDiscoveryService.direct;

import com.prototype.vulnwatch.aisecurity.aws.AwsBedrockDiscoveryService.RoleReference;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.RelationshipObservation;
import com.prototype.vulnwatch.aisecurity.service.AiGridRelationshipSemantics;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import software.amazon.awssdk.services.bedrockagentcorecontrol.BedrockAgentCoreControlClient;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetAgentRuntimeRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetGatewayRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetGatewayResponse;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.GetGatewayTargetRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListAgentRuntimeEndpointsRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListAgentRuntimeVersionsRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListAgentRuntimesRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListBrowsersRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListCodeInterpretersRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListGatewayTargetsRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListGatewaysRequest;
import software.amazon.awssdk.services.bedrockagentcorecontrol.model.ListMemoriesRequest;

/** Reads the AgentCore control plane of one region. It never contacts a gateway, target or runtime endpoint. */
final class AwsAgentCoreReader {
    private final BedrockAgentCoreControlClient client;
    private final String accountId;
    private final String region;

    AwsAgentCoreReader(BedrockAgentCoreControlClient client, String accountId, String region) {
        this.client = client;
        this.accountId = accountId;
        this.region = region;
    }

    Gateways gateways() {
        List<ArtifactObservation> gateways = new ArrayList<>();
        List<ArtifactObservation> targets = new ArrayList<>();
        List<ArtifactObservation> servers = new ArrayList<>();
        List<RelationshipObservation> targetRelationships = new ArrayList<>();
        String gatewayToken = null;
        do {
            var page = client.listGateways(ListGatewaysRequest.builder().nextToken(gatewayToken).build());
            for (var summary : page.items()) {
                var gateway = client.getGateway(GetGatewayRequest.builder().gatewayIdentifier(summary.gatewayId()).build());
                String gatewayId = gateway.gatewayArn() == null ? arn("gateway/" + summary.gatewayId()) : gateway.gatewayArn();
                Map<String, Object> attributes = new LinkedHashMap<>();
                attributes.put("status", gateway.statusAsString());
                attributes.put("protocol", gateway.protocolTypeAsString());
                attributes.put("inboundAuthType", gateway.authorizerTypeAsString());
                attributes.put("policyEngineMode", gatewayPolicyMode(gateway));
                attributes.put("endpointHost", httpsAuthority(gateway.gatewayUrl()));
                gateways.add(new ArtifactObservation(gatewayId, "MCP_GATEWAY", "AWS_AGENTCORE_GATEWAY",
                        gateway.name() == null ? summary.gatewayId() : gateway.name(), attributes));
                String targetToken = null;
                do {
                    var targetPage = client.listGatewayTargets(ListGatewayTargetsRequest.builder()
                            .gatewayIdentifier(summary.gatewayId()).nextToken(targetToken).build());
                    for (var targetSummary : targetPage.items()) {
                        var target = client.getGatewayTarget(GetGatewayTargetRequest.builder()
                                .gatewayIdentifier(summary.gatewayId()).targetId(targetSummary.targetId()).build());
                        String targetId = gatewayId + "/target/" + target.targetId();
                        String subtype = target.targetConfiguration() == null || target.targetConfiguration().type() == null
                                ? "UNKNOWN" : target.targetConfiguration().type().toString();
                        Map<String, Object> targetAttributes = new LinkedHashMap<>();
                        targetAttributes.put("status", target.statusAsString());
                        targetAttributes.put("configurationSubtype", subtype);
                        targetAttributes.put("lastSynchronizedAt", target.lastSynchronizedAt() == null
                                ? null : target.lastSynchronizedAt().toString());
                        targetAttributes.put("outboundAuthType", target.hasCredentialProviderConfigurations()
                                ? target.credentialProviderConfigurations().stream().findFirst()
                                .map(value -> value.credentialProviderTypeAsString()).orElse("UNKNOWN") : "NONE");
                        targets.add(new ArtifactObservation(targetId, "MCP_TARGET", "AWS_AGENTCORE_GATEWAY_TARGET",
                                target.name() == null ? target.targetId() : target.name(), targetAttributes));
                        targetRelationships.add(new RelationshipObservation(gatewayId, targetId, "CONTAINS_MCP_TARGET", Map.of(
                                "confidence", "DIRECT", "evidence", Map.of("sourceApi", "AgentCore GetGatewayTarget", "field", "gatewayArn"))));
                        String endpoint = target.targetConfiguration() == null || target.targetConfiguration().mcp() == null
                                || target.targetConfiguration().mcp().mcpServer() == null ? null
                                : httpsAuthority(target.targetConfiguration().mcp().mcpServer().endpoint());
                        if (endpoint != null) {
                            String serverId = targetId + "/mcp-server/" + sha256(endpoint).substring(0, 24);
                            servers.add(new ArtifactObservation(serverId, "MCP_SERVER", "AWS_AGENTCORE_MCP_SERVER", endpoint,
                                    Map.of("endpointHost", endpoint, "endpointExposure", "EXTERNAL_ENDPOINT")));
                            targetRelationships.add(new RelationshipObservation(targetId, serverId, "ROUTES_TO", Map.of(
                                    "confidence", "DIRECT", "evidence", Map.of("sourceApi", "AgentCore GetGatewayTarget", "field", "targetConfiguration.mcp.mcpServer.endpoint"))));
                        }
                    }
                    targetToken = targetPage.nextToken();
                } while (hasText(targetToken));
            }
            gatewayToken = page.nextToken();
        } while (hasText(gatewayToken));
        targets.addAll(servers);
        return new Gateways(gateways, targets, targetRelationships);
    }

    /** NONE means no policy engine is attached; an attached engine with no mode is UNKNOWN. */
    static String gatewayPolicyMode(GetGatewayResponse gateway) {
        if (gateway.policyEngineConfiguration() == null) return "NONE";
        String mode = gateway.policyEngineConfiguration().modeAsString();
        return mode == null || mode.isBlank() ? "UNKNOWN" : mode;
    }

    Runtimes runtimes() {
        List<RoleReference> roleReferences = new ArrayList<>();
        List<ArtifactObservation> artifacts = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        String token = null;
        do {
            var page = client.listAgentRuntimes(ListAgentRuntimesRequest.builder().nextToken(token).build());
            for (var runtime : page.agentRuntimes()) {
                boolean stableRuntimeArn = hasText(runtime.agentRuntimeArn());
                String runtimeId = stableRuntimeArn
                        ? runtime.agentRuntimeArn() : arn("runtime/" + runtime.agentRuntimeId());
                int relationshipStart = relationships.size();
                var detail = client.getAgentRuntime(GetAgentRuntimeRequest.builder()
                        .agentRuntimeId(runtime.agentRuntimeId()).build());
                if (hasText(detail.roleArn())) {
                    roleReferences.add(new RoleReference(runtimeId, detail.roleArn(), "ASSUMES_ROLE",
                            "GetAgentRuntime", "roleArn"));
                }
                if (detail.workloadIdentityDetails() != null
                        && hasText(detail.workloadIdentityDetails().workloadIdentityArn())) {
                    String identityArn = detail.workloadIdentityDetails().workloadIdentityArn();
                    artifacts.add(new ArtifactObservation(identityArn, "SUPPORTING_RESOURCE",
                            "AWS_AGENTCORE_WORKLOAD_IDENTITY", identityArn,
                            Map.of("providerNativeId", identityArn)));
                    relationships.add(direct(runtimeId, identityArn, "USES_EXECUTION_ROLE",
                            "GetAgentRuntime", "workloadIdentityDetails.workloadIdentityArn"));
                }
                String versionToken = null;
                do {
                    var versions = client.listAgentRuntimeVersions(ListAgentRuntimeVersionsRequest.builder()
                            .agentRuntimeId(runtime.agentRuntimeId()).nextToken(versionToken).build());
                    for (var version : versions.agentRuntimes()) {
                        String versionId = runtimeId + "/version/" + version.agentRuntimeVersion();
                        artifacts.add(new ArtifactObservation(versionId, "AI_COMPONENT",
                                "AWS_AGENTCORE_RUNTIME_VERSION", safeValue(version.agentRuntimeName()), Map.of(
                                "providerNativeId", safeValue(version.agentRuntimeId()),
                                "version", safeValue(version.agentRuntimeVersion()),
                                "status", safeValue(version.statusAsString()), "deployedArtifact", true)));
                        relationships.add(new RelationshipObservation(versionId, runtimeId, "VERSION_OF",
                                Map.of("confidence", "DIRECT", "sourceApi", "ListAgentRuntimeVersions")));
                    }
                    versionToken = versions.nextToken();
                } while (hasText(versionToken));
                String endpointToken = null;
                do {
                    var endpoints = client.listAgentRuntimeEndpoints(ListAgentRuntimeEndpointsRequest.builder()
                            .agentRuntimeId(runtime.agentRuntimeId()).nextToken(endpointToken).build());
                    for (var endpoint : endpoints.runtimeEndpoints()) {
                        String endpointId = hasText(endpoint.agentRuntimeEndpointArn())
                                ? endpoint.agentRuntimeEndpointArn() : runtimeId + "/endpoint/" + endpoint.id();
                        artifacts.add(new ArtifactObservation(endpointId, "AI_COMPONENT",
                                "AWS_AGENTCORE_RUNTIME_ENDPOINT", safeValue(endpoint.name()), Map.of(
                                "providerNativeId", safeValue(endpoint.id()),
                                "liveVersion", safeValue(endpoint.liveVersion()),
                                "targetVersion", safeValue(endpoint.targetVersion()),
                                "status", safeValue(endpoint.statusAsString()),
                                "deployedArtifact", true)));
                        relationships.add(direct(runtimeId, endpointId, "HAS_DEPLOYMENT",
                                "ListAgentRuntimeEndpoints", "agentRuntimeArn"));
                        if (hasText(endpoint.liveVersion())) {
                            relationships.add(direct(endpointId,
                                    runtimeId + "/version/" + endpoint.liveVersion(), "SERVES_VERSION",
                                    "ListAgentRuntimeEndpoints", "liveVersion"));
                        }
                    }
                    endpointToken = endpoints.nextToken();
                } while (hasText(endpointToken));
                boolean stableMembership = hasText(detail.roleArn()) || relationships.subList(relationshipStart, relationships.size()).stream()
                        .anyMatch(edge -> runtimeId.equals(edge.sourceProviderResourceId())
                                && AiGridRelationshipSemantics.SYSTEM_MEMBERSHIP_RELATIONSHIPS
                                .contains(edge.relationshipType()));
                artifacts.add(new ArtifactObservation(runtimeId, "AI_COMPONENT", "AWS_AGENTCORE_RUNTIME",
                        safeValue(runtime.agentRuntimeName()), Map.of(
                                "providerNativeId", safeValue(runtime.agentRuntimeId()),
                                "version", safeValue(runtime.agentRuntimeVersion()),
                                "status", safeValue(runtime.statusAsString()),
                                "deployedArtifact", true,
                                "stableRuntimeArnObserved", stableRuntimeArn,
                                "authoritativeWorkloadBoundaryObserved", true,
                                "stableMembershipObserved", stableMembership,
                                "agentCoreRootQualified", stableRuntimeArn && stableMembership)));
            }
            token = page.nextToken();
        } while (hasText(token));
        return new Runtimes(artifacts, relationships, roleReferences);
    }

    List<ArtifactObservation> browsers() {
        List<ArtifactObservation> artifacts = new ArrayList<>();
        String token = null;
        do {
            var page = client.listBrowsers(ListBrowsersRequest.builder().nextToken(token).build());
            for (var item : page.browserSummaries()) artifacts.add(new ArtifactObservation(item.browserArn(),
                    "AI_TOOL", "AWS_AGENTCORE_BROWSER", safeValue(item.name()), Map.of(
                    "status", safeValue(item.statusAsString()), "browserId", safeValue(item.browserId()))));
            token = page.nextToken();
        } while (hasText(token));
        return artifacts;
    }

    List<ArtifactObservation> codeInterpreters() {
        List<ArtifactObservation> artifacts = new ArrayList<>();
        String token = null;
        do {
            var page = client.listCodeInterpreters(ListCodeInterpretersRequest.builder().nextToken(token).build());
            for (var item : page.codeInterpreterSummaries()) artifacts.add(new ArtifactObservation(item.codeInterpreterArn(),
                    "AI_TOOL", "AWS_AGENTCORE_CODE_INTERPRETER", safeValue(item.name()), Map.of(
                    "status", safeValue(item.statusAsString()), "codeInterpreterId", safeValue(item.codeInterpreterId()))));
            token = page.nextToken();
        } while (hasText(token));
        return artifacts;
    }

    List<ArtifactObservation> memories() {
        List<ArtifactObservation> artifacts = new ArrayList<>();
        String token = null;
        do {
            var page = client.listMemories(ListMemoriesRequest.builder().nextToken(token).build());
            for (var item : page.memories()) artifacts.add(new ArtifactObservation(item.arn(),
                    "AI_COMPONENT", "AWS_AGENTCORE_MEMORY", item.id(), Map.of(
                    "status", safeValue(item.statusAsString()), "memoryId", safeValue(item.id()))));
            token = page.nextToken();
        } while (hasText(token));
        return artifacts;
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

    record Gateways(List<ArtifactObservation> gateways, List<ArtifactObservation> targets,
                    List<RelationshipObservation> relationships) {
    }

    record Runtimes(List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships,
                    List<RoleReference> roleReferences) {
    }
}
