package com.prototype.vulnwatch.aisecurity.service;

import java.util.List;
import org.springframework.stereotype.Component;

/** AWS connector fields owned by Bedrock, IAM, Lambda, AgentCore, and SageMaker adapters. */
@Component
public class AwsAiGridFactProducer implements AiGridFactProducer {
    @Override
    public List<ProducedFact> produce(FactInput input) {
        if (!"AWS".equalsIgnoreCase(input.provider())) return List.of();
        List<ProducedFact> facts = AiGridFactProducerSupport.facts();
        AiGridFactProducerSupport.copyStatus(input, "status", "resource.status_observed", facts);
        // The provider-neutral state that AGCF-SVC-001 and AGCF-GRD-001 read; Azure reports its provisioning state.
        AiGridFactProducerSupport.copyStatus(input, "status", "resource.state_observed", facts);
        AiGridFactProducerSupport.copy(input, "guardrailAttached", "bedrock.agent.guardrail_attached_configured", facts);
        // Provider-neutral guardrail (AGCF-AGT-003); Azure reports the deployment's content filter policy.
        AiGridFactProducerSupport.copy(input, "guardrailAttached", "guardrail.attached_configured", facts);
        // Provider-neutral store setting (AGCF-DAT-006); Azure reports Storage public blob access.
        AiGridFactProducerSupport.copy(input, "s3EffectiveBlockPublicAccessIncomplete",
                "data.public_access_allowed_configured", facts);
        // Bedrock discovery exposes this as guardrailMinimumStrength.  Keep the
        // normalized minimumStrength alias for package-driven inputs, but prefer
        // the connector field so existing observations remain evaluable.
        if (input.attributes().hasNonNull("guardrailMinimumStrength")) {
            AiGridFactProducerSupport.copy(input, "guardrailMinimumStrength",
                    "bedrock.guardrail.minimum_strength_configured", facts);
        } else {
            AiGridFactProducerSupport.copy(input, "minimumStrength",
                    "bedrock.guardrail.minimum_strength_configured", facts);
        }
        AiGridFactProducerSupport.copy(input, "aiRuntimeRole", "identity.ai_runtime_role", facts);
        copyPublicAccess(input, facts);
        AiGridFactProducerSupport.copy(input, "s3Public", "data.s3_public_access_configured", facts);
        if (input.attributes().hasNonNull("functionUrlAuthType")) {
            AiGridFactProducerSupport.copy(input, "functionUrlAuthType", "compute.lambda_url_auth_type_configured", facts);
        } else {
            AiGridFactProducerSupport.copy(input, "lambdaUrlAuthType", "compute.lambda_url_auth_type_configured", facts);
        }
        AiGridFactProducerSupport.copy(input, "foundationModel", "model.foundation_identifier_configured", facts);
        // Provider-neutral agent model (AGCF-AGT-004); Azure reports the Foundry model deployment name.
        if ("AI_AGENT".equals(input.artifactType())) {
            AiGridFactProducerSupport.copy(input, "foundationModel", "agent.model_configured", facts);
            // A harness reports any tool that runs code, its built-in shell included (AGCF-AGT-007).
            AiGridFactProducerSupport.copy(input, "codeExecutionEnabled", "agent.code_interpreter_enabled_configured", facts);
        }
        AiGridFactProducerSupport.copy(input, "lambdaArn", "compute.lambda_target_arn_configured", facts);
        String[][] iamPatterns = {
                {"iamWildcardResources", "identity.wildcard_resource_pattern_observed"},
                {"iamPassRole", "identity.pass_role_pattern_observed"},
                {"iamNotAction", "identity.not_action_pattern_observed"},
                {"iamNotResource", "identity.not_resource_pattern_observed"},
                {"permissionBoundaryAttached", "identity.permission_boundary_attached_configured"},
                {"crossAccountTrust", "identity.cross_account_trust_pattern_observed"},
                {"trustConditionsPresent", "identity.trust_condition_present_configured"},
                {"crossAccountSensitiveAccess", "identity.cross_account_sensitive_access_observed"},
                {"unapprovedPrivilegedRoleAccess", "identity.unapproved_privileged_role_access"}
        };
        // These are policy-document patterns, never effective authorization decisions.
        // A role that could not be read this run must not reuse permissions stored by an earlier read.
        if (!input.attributes().path("iamEvidenceAvailable").isBoolean()
                || input.attributes().path("iamEvidenceAvailable").asBoolean()) {
            AiGridFactProducerSupport.copy(input, "iamWildcardActions", "identity.wildcard_permission_observed", facts);
            for (String[] mapping : iamPatterns) AiGridFactProducerSupport.copy(input, mapping[0], mapping[1], facts);
        }

        AiGridFactProducerSupport.copy(input, "invocationLoggingEnabled", "logging.model_invocation_enabled_configured", facts);
        // Provider-neutral model activity logging (AGCF-SVC-003); Azure reports its diagnostic logging.
        AiGridFactProducerSupport.copy(input, "invocationLoggingEnabled", "logging.model_activity_enabled_configured", facts);
        AiGridFactProducerSupport.copy(input, "customerManagedKey", "data.customer_managed_key_configured", facts);
        AiGridFactProducerSupport.copy(input, "privateEndpointCount", "network.private_endpoint_count_configured", facts);
        AiGridFactProducerSupport.copy(input, "sourceType", "data.source_type", facts);
        AiGridFactProducerSupport.copy(input, "dataSourceCount", "data.source_count_configured", facts);
        AiGridFactProducerSupport.copy(input, "contentFilterCount", "guardrail.content_filter_count_configured", facts);
        AiGridFactProducerSupport.copy(input, "piiEntityCount", "guardrail.pii_entity_count_configured", facts);
        AiGridFactProducerSupport.copy(input, "contextualGroundingFilterCount", "guardrail.contextual_grounding_filter_count_configured", facts);
        AiGridFactProducerSupport.copy(input, "deniedTopicCount", "guardrail.denied_topic_count_configured", facts);
        AiGridFactProducerSupport.copy(input, "updatedAt", "guardrail.updated_at_observed", facts);
        AiGridFactProducerSupport.copy(input, "deletionPolicy", "data.deletion_policy_configured", facts);
        AiGridFactProducerSupport.copyWord(input, "providerName", "model.provider_name_observed", facts);
        AiGridFactProducerSupport.copyWord(input, "modelIdentifier", "model.identifier_observed", facts);
        AiGridFactProducerSupport.copyStatus(input, "modelLifecycleStatus", "model.lifecycle_status_observed", facts);
        AiGridFactProducerSupport.copy(input, "configurationSubtype", "mcp.target_subtype_configured", facts);
        AiGridFactProducerSupport.copy(input, "endpointHost", "mcp.server_hostname_configured", facts);
        if ("AWS_AGENTCORE_GATEWAY_TARGET".equals(input.nativeKind())
                && !input.attributes().hasNonNull("endpointHost")) {
            facts.add(AiGridFactProducerSupport.known("mcp.server_hostname_configured",
                    com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.textNode("NOT_APPLICABLE"),
                    "nativeKind"));
        }
        if (("AWS_AGENTCORE_MCP_SERVER".equals(input.nativeKind())
                || "AWS_AGENTCORE_HARNESS_MCP_SERVER".equals(input.nativeKind()))
                && !input.attributes().hasNonNull("configurationSubtype")) {
            facts.add(AiGridFactProducerSupport.known("mcp.target_subtype_configured",
                    com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.textNode("NOT_APPLICABLE"),
                    "nativeKind"));
        }
        AiGridFactProducerSupport.copy(input, "vpcId", "network.vpc_id_configured", facts);
        AiGridFactProducerSupport.copyWord(input, "appNetworkAccessType", "network.app_access_type_configured", facts);
        AiGridFactProducerSupport.copy(input, "instanceType", "compute.instance_type_configured", facts);
        AiGridFactProducerSupport.copy(input, "aclSupport", "data.source_acl_enforced", facts);
        AiGridFactProducerSupport.copy(input, "retrievalMode", "data.retrieval_mode", facts);
        AiGridFactProducerSupport.copy(input, "publicContentAccess", "data.source_public_content_access", facts);
        AiGridFactProducerSupport.copy(input, "privateEndpoint", "mcp.private_endpoint", facts);
        AiGridFactProducerSupport.copy(input, "lastSynchronizedAt", "mcp.last_synchronized_at", facts);
        if ("PUBLIC_NETWORK_REACHABLE".equals(input.attributes().path("endpointExposure").asText())) {
            AiGridFactProducerSupport.copy(input, "endpointExposure", "mcp.endpoint_exposure", facts);
        }
        AiGridFactProducerSupport.copy(input, "configuredAuthType", "mcp.configured_auth_type", facts);
        AiGridFactProducerSupport.copyWord(input, "inboundAuthType", "mcp.inbound_auth_type", facts);
        AiGridFactProducerSupport.copyWord(input, "outboundAuthType", "mcp.outbound_auth_type", facts);
        copyOutboundAuthConfigured(input, facts);
        AiGridFactProducerSupport.copyStatus(input, "status", "mcp.target_status", facts);
        // Phase 2 normalized facts are deliberately scalar classifications.  The
        // connector may derive them from bounded IAM, S3, telemetry, registry, or
        // SageMaker calls; this producer never persists provider policy bodies.
        String[][] phase2Attributes = {
                {"effectiveAccessExceedsApprovedMatrix", "identity.effective_access_exceeds_approved_matrix"},
                {"restrictionControlsIncomplete", "identity.restriction_controls_incomplete"},
                {"s3EffectiveBlockPublicAccessIncomplete", "data.s3_effective_block_public_access_incomplete"},
                {"s3DefaultEncryptionConfigured", "data.s3_default_encryption_configured"},
                {"s3CustomerManagedKeyConfigured", "data.s3_customer_managed_key_configured"},
                {"s3UnapprovedCrossAccountPrincipal", "data.s3_unapproved_cross_account_principal"},
                {"s3TlsEnforced", "data.s3_tls_enforced"},
                {"vectorStorePublicNetworkAccess", "data.vector_store_public_network_access"},
                {"vectorStoreEncryptionConfigured", "data.vector_store_encryption_configured"},
                {"vectorStorePrincipalBoundaryConfigured", "data.vector_store_principal_boundary_configured"},
                {"bedrockBudgetConfigured", "consumption.bedrock_budget_configured"},
                {"bedrockQuotaAlarmConfigured", "consumption.bedrock_quota_alarm_configured"},
                {"bedrockQuotaUtilizationExceedsThreshold", "consumption.bedrock_quota_utilization_exceeds_threshold"},
                {"bedrockThrottlingAlarmEffective", "consumption.bedrock_throttling_alarm_effective"},
                {"bedrockUsageExceedsThreshold", "consumption.bedrock_usage_exceeds_threshold"},
                {"modelSignatureAttestationPresent", "provenance.model_signature_attestation_present"},
                {"modelApprovedRegistryLineage", "provenance.model_approved_registry_lineage"},
                {"modelSbomCoveragePresent", "provenance.model_sbom_coverage_present"},
                {"modelVulnerabilityBaselinePass", "provenance.model_vulnerability_baseline_pass"},
                {"datasetVersionChecksumPinned", "provenance.dataset_version_checksum_pinned"},
                {"datasetLineagePresent", "provenance.dataset_lineage_present"},
                {"datasetChangedAfterApproval", "provenance.dataset_changed_after_approval"},
                {"endpointPublicWithoutAdequateAuth", "mcp.endpoint_public_without_adequate_auth"},
                {"endpointTlsBaselinePass", "mcp.endpoint_tls_baseline_pass"},
                {"sagemakerNetworkIsolationEnabled", "model.sagemaker_network_isolation_enabled"},
                {"sagemakerStorageCustomerManagedKey", "model.sagemaker_storage_customer_managed_key"},
                {"sagemakerRootAccessEnabled", "model.sagemaker_root_access_enabled"},
                {"sagemakerImageBaselinePass", "model.sagemaker_image_baseline_pass"},
                {"effectivePublicAccess", "data.s3_effective_public_access"},
                {"externalAccountIds", "data.s3_external_account_ids"},
                {"externalAccountsComplete", "data.s3_external_accounts_complete"},
                {"effectivePublicContentAccess", "data.s3_effective_public_content_access"},
                {"policyEngineMode", "mcp.policy_engine_mode_configured"},
                {"inboundAuthAuthoritative", "mcp.inbound_auth_authoritative"},
                {"outboundAuthAuthoritative", "mcp.outbound_auth_authoritative"},
        };
        for (String[] mapping : phase2Attributes) AiGridFactProducerSupport.copy(input, mapping[0], mapping[1], facts);
        // Provider-neutral store settings (AGCF-DAT-013, AGCF-DAT-014); Azure reports them for Storage and Search.
        AiGridFactProducerSupport.copy(input, "s3TlsEnforced", "data.store_encrypted_transport_enforced", facts);
        AiGridFactProducerSupport.copy(input, "s3CustomerManagedKeyConfigured", "data.store_customer_managed_key_configured", facts);
        AiGridFactProducerSupport.copy(input, "vectorStoreEncryptionConfigured", "data.store_customer_managed_key_configured", facts);
        String kmsKey = input.attributes().path("kmsKeyArn").asText("");
        if (kmsKey.isBlank()) kmsKey = input.attributes().path("modelKmsKeyArn").asText("");
        if (input.attributes().has("kmsKeyArn") || input.attributes().has("modelKmsKeyArn")) {
            facts.add(AiGridFactProducerSupport.known("data.customer_managed_key_configured",
                    com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.booleanNode(!kmsKey.isBlank()),
                    input.attributes().has("kmsKeyArn") ? "kmsKeyArn" : "modelKmsKeyArn"));
        }
        if ("AI_AGENT".equals(input.artifactType())) {
            AiGridFactProducerSupport.copyStatus(input, "status", "agent.status_observed", facts);
            if (input.attributes().has("executionRoleArn")) {
                boolean present = !input.attributes().path("executionRoleArn").asText("").isBlank();
                facts.add(AiGridFactProducerSupport.known("identity.execution_role_present_configured",
                        com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.booleanNode(present), "executionRoleArn"));
            }
        }
        return List.copyOf(facts);
    }

    private void copyPublicAccess(FactInput input, List<ProducedFact> facts) {
        String attribute = input.attributes().hasNonNull("publicNetworkUnrestricted") ? "publicNetworkUnrestricted"
                : input.attributes().hasNonNull("publiclyAccessible") ? "publiclyAccessible"
                : input.attributes().hasNonNull("publicEndpoint") ? "publicEndpoint" : null;
        if (attribute != null) AiGridFactProducerSupport.copy(input, attribute, "network.public_access_configured", facts);
    }

    /**
     * Provider-neutral tool login (AGCF-AGT-001): false when the gateway target calls its tool with no credential,
     * true for a known credential type. Any other value is left unstated, so the rule cannot pass on a guess.
     */
    private static void copyOutboundAuthConfigured(FactInput input, List<ProducedFact> facts) {
        com.fasterxml.jackson.databind.JsonNode value = input.attributes().get("outboundAuthType");
        if (value == null || value.isNull()) return;
        String type = value.asText("").trim();
        if (type.isEmpty() || "UNKNOWN".equalsIgnoreCase(type)) {
            facts.add(AiGridFactProducerSupport.unknown("mcp.outbound_auth_configured", "outboundAuthType"));
        } else if ("NONE".equals(type) || List.of("GATEWAY_IAM_ROLE", "AWS_IAM", "OAUTH", "API_KEY").contains(type)) {
            facts.add(AiGridFactProducerSupport.known("mcp.outbound_auth_configured",
                    com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.booleanNode(!"NONE".equals(type)),
                    "outboundAuthType"));
        }
    }
}
