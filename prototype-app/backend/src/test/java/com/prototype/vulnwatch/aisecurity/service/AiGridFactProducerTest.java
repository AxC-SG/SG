package com.prototype.vulnwatch.aisecurity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AiGridFactProducerTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void awsProducerEmitsOnlyOwnedDirectProviderEvidence() throws Exception {
        var input = new AiGridFactProducer.FactInput("AWS", "BEDROCK_AGENTS", "AI_AGENT", "BEDROCK_AGENT",
                mapper.readTree("{\"guardrailAttached\":false,\"guardrailMinimumStrength\":\"LOW\",\"localAuthEnabled\":true}"), null, null, Instant.now());

        Map<String, AiGridFactProducer.ProducedFact> facts = new AwsAiGridFactProducer().produce(input).stream()
                .collect(java.util.stream.Collectors.toMap(AiGridFactProducer.ProducedFact::factKey, value -> value));

        assertFalse(facts.get("bedrock.agent.guardrail_attached_configured").value().asBoolean());
        assertEquals("LOW", facts.get("bedrock.guardrail.minimum_strength_configured").value().asText());
        assertEquals("KNOWN", facts.get("bedrock.agent.guardrail_attached_configured").state());
        assertEquals("DIRECT_PROVIDER_ATTRIBUTE", facts.get("bedrock.agent.guardrail_attached_configured").confidenceMethod());
        assertFalse(facts.containsKey("identity.local_auth_enabled_configured"));
    }

    @Test
    void storeSettingsAreAlsoReportedUnderTheirProviderNeutralNames() throws Exception {
        String[][] cases = {
                {"AWS", "AWS_S3_BUCKET", "{\"s3TlsEnforced\":false,\"s3CustomerManagedKeyConfigured\":true}"},
                {"AWS", "AWS_OPENSEARCH_SERVERLESS_COLLECTION", "{\"vectorStoreEncryptionConfigured\":true}"},
                {"AZURE", "AZURE_STORAGE_ACCOUNTS", "{\"storageSecureTransferTlsBaseline\":false,\"storageCustomerManagedKey\":true}"},
                {"AZURE", "AZURE_SEARCH_SERVICES", "{\"encryptionCustomerManagedKey\":true}"}};
        for (String[] item : cases) {
            boolean aws = "AWS".equals(item[0]);
            var input = new AiGridFactProducer.FactInput(item[0], "F", "DATA_STORE", item[1], mapper.readTree(item[2]), null, null, Instant.now());
            assertEquals(true, fact(aws, input, "data.store_customer_managed_key_configured").value().asBoolean(), item[1]);
            if (item[2].contains("Tls")) {
                assertFalse(fact(aws, input, "data.store_encrypted_transport_enforced").value().asBoolean(), item[1]);
            }
        }
        // A setting that was not read gives no fact, so the rule cannot decide.
        var unread = new AiGridFactProducer.FactInput("AZURE", "F", "DATA_STORE", "AZURE_STORAGE_ACCOUNTS",
                mapper.readTree("{\"storageSecureTransferTlsBaseline\":null}"), null, null, Instant.now());
        assertTrue(new AzureAiGridFactProducer().produce(unread).stream()
                .noneMatch(fact -> fact.factKey().startsWith("data.store_")));
    }

    @Test
    void anUnreadRoleNeverReusesPermissionsStoredEarlier() throws Exception {
        for (boolean available : new boolean[] {true, false}) {
            var input = new AiGridFactProducer.FactInput("AWS", "SAGEMAKER_COMPUTE", "SUPPORTING_RESOURCE", "AWS_IAM_ROLE",
                    mapper.readTree("{\"iamEvidenceAvailable\":" + available
                            + ",\"iamWildcardActions\":false,\"iamPassRole\":false}"), null, null, Instant.now());
            var keys = new AwsAiGridFactProducer().produce(input).stream()
                    .map(AiGridFactProducer.ProducedFact::factKey).toList();
            assertEquals(available, keys.contains("identity.wildcard_permission_observed"));
            assertEquals(available, keys.contains("identity.pass_role_pattern_observed"));
        }
    }

    @Test
    void statusesAreCapitalLettersAndUnknownWordsAreNoAnswer() throws Exception {
        for (boolean aws : new boolean[] {true, false}) {
            var known = new AiGridFactProducer.FactInput(aws ? "AWS" : "AZURE", "F", "T", "K",
                    mapper.readTree("{\"status\":\"Update_Failed\"}"), null, null, Instant.now());
            assertEquals("UPDATE_FAILED", fact(aws, known, "resource.status_observed").value().asText());
            for (String word : new String[] {"", " ", "unknown", "UNKNOWN"}) {
                var unknown = new AiGridFactProducer.FactInput(aws ? "AWS" : "AZURE", "F", "T", "K",
                        mapper.readTree("{\"status\":\"" + word + "\"}"), null, null, Instant.now());
                assertEquals("UNKNOWN", fact(aws, unknown, "resource.status_observed").state());
            }
        }
        for (String word : new String[] {"", "UNKNOWN"}) {
            var login = new AiGridFactProducer.FactInput("AWS", "F", "T", "K",
                    mapper.readTree("{\"inboundAuthType\":\"" + word + "\"}"), null, null, Instant.now());
            assertEquals("UNKNOWN", fact(true, login, "mcp.inbound_auth_type").state());
            var azure = new AiGridFactProducer.FactInput("AZURE", "F", "T", "K",
                    mapper.readTree("{\"configuredAuthType\":\"" + word + "\"}"), null, null, Instant.now());
            assertEquals("UNKNOWN", fact(false, azure, "mcp.configured_auth_type").state());
        }
    }

    private static AiGridFactProducer.ProducedFact fact(boolean aws, AiGridFactProducer.FactInput input, String key) {
        return (aws ? new AwsAiGridFactProducer() : new AzureAiGridFactProducer()).produce(input).stream()
                .filter(fact -> key.equals(fact.factKey())).findFirst().orElseThrow();
    }

    @Test
    void unknownSensitivityIsExplicitEvidenceNotAFalseNegative() {
        var input = new AiGridFactProducer.FactInput("AZURE", "AZURE_PURVIEW", "DATA_STORE", "AZURE_SEARCH_INDEX",
                mapper.createObjectNode(), "UNKNOWN", "AZURE_PURVIEW", Instant.now());

        var fact = new CommonAiGridFactProducer(mapper).produce(input).stream()
                .filter(value -> value.factKey().equals("data.source_sensitivity")).findFirst().orElseThrow();

        assertEquals("UNKNOWN", fact.state());
        assertEquals("UNKNOWN", fact.value().asText());
        assertTrue(fact.derivationInputs().contains("attributes.piiScanStatus"));
    }

    @Test
    void producerPreservesConnectorStatusAndConfiguredCountsAsTypedFacts() throws Exception {
        var input = new AiGridFactProducer.FactInput("AWS", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL",
                mapper.readTree("{\"status\":\"FAILED\",\"contentFilterCount\":0}"), null, null, Instant.now());

        Map<String, AiGridFactProducer.ProducedFact> facts = new AwsAiGridFactProducer().produce(input).stream()
                .collect(java.util.stream.Collectors.toMap(AiGridFactProducer.ProducedFact::factKey, value -> value));

        assertEquals("FAILED", facts.get("resource.status_observed").value().asText());
        assertEquals(0, facts.get("guardrail.content_filter_count_configured").value().intValue());
        assertEquals("CONFIGURATION", facts.get("resource.status_observed").evidenceClass());
    }

    @Test
    void azureOwnerTagUsesAnExplicitPresenceFact() throws Exception {
        var input = new AiGridFactProducer.FactInput("AZURE", "AZURE_AI_ACCOUNTS", "AI_SERVICE", "AZURE_AI_ACCOUNTS",
                mapper.readTree("{\"tags\":{\"Owner\":\"security-team\"}}"), null, null, Instant.now());
        var fact = new AzureAiGridFactProducer().produce(input).stream()
                .filter(value -> value.factKey().equals("owner.owner_tag_present_configured")).findFirst().orElseThrow();

        assertTrue(fact.value().asBoolean());
    }

    @Test
    void awsProducerNormalizesRemainingGuardrailModelAndNetworkContracts() throws Exception {
        var input = new AiGridFactProducer.FactInput("AWS", "BEDROCK_GUARDRAILS", "AI_GUARDRAIL", "AWS_BEDROCK_GUARDRAIL",
                mapper.readTree("""
                        {"piiEntityCount":0,"contextualGroundingFilterCount":1,"deniedTopicCount":2,
                         "updatedAt":"2026-01-01T00:00:00Z","kmsKeyArn":"arn:aws:kms:region:account:key/id",
                         "foundationModel":"amazon.nova-pro-v1:0","vpcId":"vpc-123","instanceType":"ml.t3.medium"}
                        """), null, null, Instant.now());
        Map<String, AiGridFactProducer.ProducedFact> facts = new AwsAiGridFactProducer().produce(input).stream()
                .collect(java.util.stream.Collectors.toMap(AiGridFactProducer.ProducedFact::factKey, value -> value));

        assertEquals(0, facts.get("guardrail.pii_entity_count_configured").value().intValue());
        assertEquals("amazon.nova-pro-v1:0", facts.get("model.foundation_identifier_configured").value().asText());
        assertEquals("vpc-123", facts.get("network.vpc_id_configured").value().asText());
        assertTrue(facts.get("data.customer_managed_key_configured").value().asBoolean());
    }

    @Test
    void azureProducerNormalizesAllowlistAndRbacContracts() throws Exception {
        var input = new AiGridFactProducer.FactInput("AZURE", "AZURE_RBAC_GLOBAL", "IDENTITY", "AZURE_RBAC_GLOBAL",
                mapper.readTree("""
                        {"raiPolicyMode":"Default","modelPublisher":"Microsoft","toolType":"function",
                         "assignmentScope":"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a",
                         "principalType":"ServicePrincipal","conditionVersion":"2.0",
                         "tags":{"environment":"prod","criticality":"high"}}
                        """), null, null, Instant.now());
        Map<String, AiGridFactProducer.ProducedFact> facts = new AzureAiGridFactProducer().produce(input).stream()
                .collect(java.util.stream.Collectors.toMap(AiGridFactProducer.ProducedFact::factKey, value -> value));

        assertEquals("Default", facts.get("guardrail.rai_mode_configured").value().asText());
        assertEquals("ServicePrincipal", facts.get("identity.principal_type_configured").value().asText());
        assertTrue(facts.get("resource.required_tags_present_configured").value().asBoolean());
    }

    @Test
    void bothProvidersReportTheSharedFactsUnderOneName() throws Exception {
        assertEquals("FAILED", fact(true, input("AWS", "{\"status\":\"Failed\"}"), "resource.state_observed").value().asText());
        assertEquals("CANCELED", fact(false, input("AZURE", "{\"provisioningState\":\"Canceled\",\"status\":\"Running\"}"),
                "resource.state_observed").value().asText(), "Azure state is the provisioning state, not the service status");
        assertTrue(fact(false, input("AZURE", "{\"localAuthEnabled\":true}"), "identity.key_auth_enabled_configured").value().asBoolean());
        assertFalse(fact(false, input("AZURE", "{\"mlLocalAuthEnabled\":false}"), "identity.key_auth_enabled_configured").value().asBoolean());
        assertTrue(fact(false, input("AZURE", "{\"searchLocalAuthEnabled\":true}"), "identity.key_auth_enabled_configured").value().asBoolean());
        assertFalse(fact(true, input("AWS", "{\"invocationLoggingEnabled\":false}"), "logging.model_activity_enabled_configured").value().asBoolean());
        assertTrue(fact(false, input("AZURE", "{\"diagnosticLoggingEnabled\":true}"), "logging.model_activity_enabled_configured").value().asBoolean());
        assertEquals(0, fact(false, input("AZURE", "{\"raiFilterCount\":0}"), "guardrail.content_filter_count_configured").value().asInt());
        var deployment = input("AZURE", "{\"modelPublisher\":\"OpenAI\",\"modelName\":\"gpt-4o\"}");
        assertEquals("OpenAI", fact(false, deployment, "model.provider_name_observed").value().asText());
        assertEquals("gpt-4o", fact(false, deployment, "model.identifier_observed").value().asText());
        assertFalse(fact(false, input("AZURE", "{\"foundryAuthAuthoritative\":false}"), "mcp.outbound_auth_configured").value().asBoolean());
    }

    @Test
    void aGatewayTargetLoginIsStatedOnlyForAKnownType() throws Exception {
        assertFalse(fact(true, input("AWS", "{\"outboundAuthType\":\"NONE\"}"), "mcp.outbound_auth_configured").value().asBoolean());
        for (String type : new String[] {"GATEWAY_IAM_ROLE", "OAUTH", "API_KEY"}) {
            assertTrue(fact(true, input("AWS", "{\"outboundAuthType\":\"" + type + "\"}"), "mcp.outbound_auth_configured").value().asBoolean());
        }
        assertEquals("UNKNOWN", fact(true, input("AWS", "{\"outboundAuthType\":\"UNKNOWN\"}"), "mcp.outbound_auth_configured").state());
        assertFalse(new AwsAiGridFactProducer().produce(input("AWS", "{\"outboundAuthType\":\"NEW_TYPE\"}")).stream()
                .anyMatch(value -> "mcp.outbound_auth_configured".equals(value.factKey())), "A new type is no answer");
    }

    private AiGridFactProducer.FactInput input(String provider, String attributes) throws Exception {
        return new AiGridFactProducer.FactInput(provider, "F", "T", "K", mapper.readTree(attributes), null, null, Instant.now());
    }
}
