package com.prototype.vulnwatch.aisecurity.aws;

import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.RelationshipObservation;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import software.amazon.awssdk.core.document.Document;
import software.amazon.awssdk.services.bedrockagent.BedrockAgentClient;
import software.amazon.awssdk.services.opensearchserverless.OpenSearchServerlessClient;
import software.amazon.awssdk.services.opensearchserverless.model.SecurityPolicyType;

/** Reads the network policy of each OpenSearch Serverless collection that a knowledge base uses. */
final class AwsVectorStoreReader {
    private final BedrockAgentClient bedrock;
    private final OpenSearchServerlessClient search;

    AwsVectorStoreReader(BedrockAgentClient bedrock, OpenSearchServerlessClient search) {
        this.bedrock = bedrock;
        this.search = search;
    }

    Result read(java.util.function.UnaryOperator<String> knowledgeBaseArn) {
        Map<String, List<String>> users = new LinkedHashMap<>();
        for (var page : bedrock.listKnowledgeBasesPaginator(request -> { })) {
            for (var summary : page.knowledgeBaseSummaries()) {
                var storage = bedrock.getKnowledgeBase(request -> request.knowledgeBaseId(summary.knowledgeBaseId()))
                        .knowledgeBase().storageConfiguration();
                var collection = storage == null ? null : storage.opensearchServerlessConfiguration();
                if (collection == null || collection.collectionArn() == null) continue;
                users.computeIfAbsent(collection.collectionArn(), ignored -> new ArrayList<>())
                        .add(knowledgeBaseArn.apply(summary.knowledgeBaseId()));
            }
        }
        if (users.isEmpty()) return new Result(List.of(), List.of());
        List<Document> policies = new ArrayList<>();
        for (var page : search.listSecurityPoliciesPaginator(request -> request.type(SecurityPolicyType.NETWORK))) {
            for (var summary : page.securityPolicySummaries()) {
                policies.add(search.getSecurityPolicy(request -> request.type(SecurityPolicyType.NETWORK)
                        .name(summary.name())).securityPolicyDetail().policy());
            }
        }
        Map<String, String> names = new LinkedHashMap<>();
        for (var page : search.listCollectionsPaginator(request -> { })) {
            page.collectionSummaries().forEach(collection -> names.put(collection.arn(), collection.name()));
        }
        List<ArtifactObservation> artifacts = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        users.forEach((arn, knowledgeBases) -> {
            String id = arn.substring(arn.lastIndexOf('/') + 1);
            String name = names.get(arn);
            Boolean open = name == null ? null : openToPublic(policies, name);
            artifacts.add(new ArtifactObservation(arn, "DATA_STORE", "AWS_OPENSEARCH_SERVERLESS_COLLECTION",
                    name == null ? id : name, open == null ? Map.of("storeType", "OPENSEARCH_SERVERLESS")
                    : Map.of("storeType", "OPENSEARCH_SERVERLESS", "vectorStorePublicNetworkAccess", open)));
            for (String knowledgeBase : knowledgeBases) {
                relationships.add(new RelationshipObservation(knowledgeBase, arn, "BACKED_BY_DATA_STORE",
                        Map.of("confidence", "DIRECT", "evidence", Map.of(
                                "sourceApi", "Bedrock GetKnowledgeBase", "field", "storageConfiguration.collectionArn"))));
            }
        });
        return new Result(artifacts, relationships);
    }

    /** Null means no network policy names the collection, so nothing was proved. */
    static Boolean openToPublic(List<Document> policies, String collection) {
        Boolean result = null;
        for (Document policy : policies) {
            for (Document block : policy.isList() ? policy.asList() : List.of(policy)) {
                Map<String, Document> fields = block.asMap();
                Document rules = fields.get("Rules");
                if (rules == null || !rules.isList()) continue;
                for (Document rule : rules.asList()) {
                    Document type = rule.asMap().get("ResourceType");
                    Document resources = rule.asMap().get("Resource");
                    if (type == null || !"collection".equals(type.asString()) || resources == null) continue;
                    boolean names = resources.asList().stream().anyMatch(value -> matches(value.asString(), collection));
                    if (!names) continue;
                    Document open = fields.get("AllowFromPublic");
                    if (open != null && open.asBoolean()) return true;
                    result = false;
                }
            }
        }
        return result;
    }

    private static boolean matches(String pattern, String collection) {
        String name = "collection/" + collection;
        return pattern.endsWith("*") ? name.startsWith(pattern.substring(0, pattern.length() - 1)) : name.equals(pattern);
    }

    record Result(List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships) { }
}
