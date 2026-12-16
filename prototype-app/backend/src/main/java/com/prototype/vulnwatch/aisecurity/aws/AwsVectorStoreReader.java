package com.prototype.vulnwatch.aisecurity.aws;

import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ArtifactObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.RelationshipObservation;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiGridProviderCallCounter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.document.Document;
import software.amazon.awssdk.services.bedrockagent.BedrockAgentClient;
import software.amazon.awssdk.services.opensearchserverless.OpenSearchServerlessClient;
import software.amazon.awssdk.services.opensearchserverless.model.AccessPolicyType;
import software.amazon.awssdk.services.opensearchserverless.model.SecurityPolicyType;

/**
 * Reads the network and encryption policies of each OpenSearch Serverless collection that a knowledge base uses,
 * and the data access policies that name it. Access policies need their own permission, so whether they could be
 * read is reported for the whole scan ({@link Result#accessStatus()}); a value that was not read is left out.
 */
final class AwsVectorStoreReader {
    private static final Pattern IAM_ACCOUNT = Pattern.compile("arn:[a-z-]+:(?:iam|sts)::(\\d{12}):.+");
    private static final Pattern SAML_ACCOUNT = Pattern.compile("saml/(\\d{12})/.+");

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
        if (users.isEmpty()) return new Result(List.of(), List.of(), ScopeStatus.COMPLETE);
        List<Document> policies = securityPolicies(SecurityPolicyType.NETWORK);
        // Same permission as the network policies; a failure leaves the setting unknown instead of failing the scan.
        List<Document> encryption;
        try {
            encryption = securityPolicies(SecurityPolicyType.ENCRYPTION);
        } catch (AiGridProviderCallCounter.ProviderCallBudgetExceededException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            encryption = null;
        }
        List<Document> access = new ArrayList<>();
        ScopeStatus accessStatus = ScopeStatus.COMPLETE;
        try {
            for (var page : search.listAccessPoliciesPaginator(request -> request.type(AccessPolicyType.DATA))) {
                for (var summary : page.accessPolicySummaries()) {
                    access.add(search.getAccessPolicy(request -> request.type(AccessPolicyType.DATA)
                            .name(summary.name())).accessPolicyDetail().policy());
                }
            }
        } catch (AiGridProviderCallCounter.ProviderCallBudgetExceededException ex) {
            throw ex;
        } catch (AwsServiceException ex) {
            String code = ex.awsErrorDetails() == null ? "" : ex.awsErrorDetails().errorCode();
            accessStatus = ex.statusCode() == 403 || code.toLowerCase(java.util.Locale.ROOT).contains("accessdenied")
                    ? ScopeStatus.UNAUTHORIZED : ScopeStatus.ERROR;
            access = null;
        } catch (RuntimeException ex) {
            accessStatus = ScopeStatus.ERROR;
            access = null;
        }
        Map<String, String> names = new LinkedHashMap<>();
        for (var page : search.listCollectionsPaginator(request -> { })) {
            page.collectionSummaries().forEach(collection -> names.put(collection.arn(), collection.name()));
        }
        List<ArtifactObservation> artifacts = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        List<Document> accessPolicies = access;
        List<Document> encryptionPolicies = encryption;
        users.forEach((arn, knowledgeBases) -> {
            String id = arn.substring(arn.lastIndexOf('/') + 1);
            String name = names.get(arn);
            Map<String, Object> attributes = new LinkedHashMap<>();
            attributes.put("storeType", "OPENSEARCH_SERVERLESS");
            if (name != null) {
                put(attributes, "vectorStorePublicNetworkAccess", openToPublic(policies, name));
                if (encryptionPolicies != null) {
                    put(attributes, "vectorStoreEncryptionConfigured", customerManagedKey(encryptionPolicies, name));
                }
                if (accessPolicies != null) {
                    put(attributes, "vectorStorePrincipalBoundaryConfigured",
                            principalsInAccount(accessPolicies, name, account(arn)));
                }
            }
            artifacts.add(new ArtifactObservation(arn, "DATA_STORE", "AWS_OPENSEARCH_SERVERLESS_COLLECTION",
                    name == null ? id : name, attributes));
            for (String knowledgeBase : knowledgeBases) {
                relationships.add(new RelationshipObservation(knowledgeBase, arn, "BACKED_BY_DATA_STORE",
                        Map.of("confidence", "DIRECT", "evidence", Map.of(
                                "sourceApi", "Bedrock GetKnowledgeBase", "field", "storageConfiguration.collectionArn"))));
            }
        });
        return new Result(artifacts, relationships, accessStatus);
    }

    private List<Document> securityPolicies(SecurityPolicyType type) {
        List<Document> result = new ArrayList<>();
        for (var page : search.listSecurityPoliciesPaginator(request -> request.type(type))) {
            for (var summary : page.securityPolicySummaries()) {
                result.add(search.getSecurityPolicy(request -> request.type(type)
                        .name(summary.name())).securityPolicyDetail().policy());
            }
        }
        return result;
    }

    /** Null means no network policy names the collection, so nothing was proved. */
    static Boolean openToPublic(List<Document> policies, String collection) {
        Boolean result = null;
        for (Document policy : policies) {
            for (Document block : policy.isList() ? policy.asList() : List.of(policy)) {
                if (!namesCollection(block, collection)) continue;
                Document open = block.asMap().get("AllowFromPublic");
                if (open != null && open.asBoolean()) return true;
                result = false;
            }
        }
        return result;
    }

    /**
     * True when the encryption policies that name the collection use a key of your own (KmsARN), false when they use
     * an AWS owned key, null when none names it or they disagree.
     */
    static Boolean customerManagedKey(List<Document> policies, String collection) {
        Boolean result = null;
        for (Document policy : policies) {
            for (Document block : policy.isList() ? policy.asList() : List.of(policy)) {
                if (!namesCollection(block, collection)) continue;
                Map<String, Document> fields = block.asMap();
                Document owned = fields.get("AWSOwnedKey");
                Document key = fields.get("KmsARN");
                Boolean own = owned != null && owned.isBoolean() && owned.asBoolean() ? Boolean.FALSE
                        : key != null && key.isString() && !key.asString().isBlank() ? Boolean.TRUE : null;
                if (own == null) return null;
                if (result != null && !result.equals(own)) return null;
                result = own;
            }
        }
        return result;
    }

    /**
     * True when every principal that a data access policy naming the collection (or one of its indexes) grants is in
     * the collection's own account; false when any is another account, a wildcard or a form that names no account.
     * No policy naming the collection grants nobody, so that is true too.
     */
    static boolean principalsInAccount(List<Document> policies, String collection, String account) {
        for (Document policy : policies) {
            for (Document block : policy.isList() ? policy.asList() : List.of(policy)) {
                Map<String, Document> fields = block.asMap();
                Document rules = fields.get("Rules");
                if (rules == null || !rules.isList()) continue;
                boolean names = false;
                for (Document rule : rules.asList()) {
                    Document type = rule.asMap().get("ResourceType");
                    Document resources = rule.asMap().get("Resource");
                    if (type == null || resources == null || !resources.isList()) continue;
                    for (Document resource : resources.asList()) {
                        String pattern = resource.asString();
                        names |= "collection".equals(type.asString()) && matches(pattern, "collection/" + collection)
                                || "index".equals(type.asString()) && pattern.startsWith("index/")
                                && matchesPrefix(pattern.substring("index/".length()), collection);
                    }
                }
                if (!names) continue;
                Document principals = fields.get("Principal");
                if (principals == null || !principals.isList()) return false;
                for (Document principal : principals.asList()) {
                    String value = principal.isString() ? principal.asString() : "";
                    if (!account.equals(principalAccount(value))) return false;
                }
            }
        }
        return true;
    }

    private static String principalAccount(String principal) {
        Matcher iam = IAM_ACCOUNT.matcher(principal);
        if (iam.matches()) return iam.group(1);
        Matcher saml = SAML_ACCOUNT.matcher(principal);
        return saml.matches() ? saml.group(1) : null;
    }

    private static String account(String collectionArn) {
        String[] parts = collectionArn.split(":");
        return parts.length > 4 ? parts[4] : "";
    }

    private static boolean namesCollection(Document block, String collection) {
        Document rules = block.asMap().get("Rules");
        if (rules == null || !rules.isList()) return false;
        for (Document rule : rules.asList()) {
            Document type = rule.asMap().get("ResourceType");
            Document resources = rule.asMap().get("Resource");
            if (type == null || !"collection".equals(type.asString()) || resources == null) continue;
            if (resources.asList().stream().anyMatch(value -> matches(value.asString(), "collection/" + collection))) {
                return true;
            }
        }
        return false;
    }

    private static boolean matches(String pattern, String name) {
        return pattern.endsWith("*") ? name.startsWith(pattern.substring(0, pattern.length() - 1)) : name.equals(pattern);
    }

    /** An index pattern is "collection/index"; only its collection part decides. */
    private static boolean matchesPrefix(String indexPattern, String collection) {
        int slash = indexPattern.indexOf('/');
        String collectionPattern = slash < 0 ? indexPattern : indexPattern.substring(0, slash);
        return matches(collectionPattern, collection) || slash < 0 && indexPattern.endsWith("*")
                && collection.startsWith(indexPattern.substring(0, indexPattern.length() - 1));
    }

    private static void put(Map<String, Object> attributes, String key, Object value) {
        if (value != null) attributes.put(key, value);
    }

    record Result(List<ArtifactObservation> artifacts, List<RelationshipObservation> relationships,
                  ScopeStatus accessStatus) { }
}
