package com.prototype.vulnwatch.aisecurity.aws;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.service.AiGridProviderCallCounter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.s3.S3Client;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import software.amazon.awssdk.services.s3.model.GetBucketAclRequest;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.GetBucketPolicyRequest;
import software.amazon.awssdk.services.s3.model.GetBucketPolicyStatusRequest;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3control.S3ControlClient;

/**
 * Reads one bucket's public-access, transport and encryption settings. A setting that cannot be read is left out,
 * never recorded as safe, so rules that need it report UNKNOWN. Policy bodies are read in memory and never stored.
 * Default encryption needs its own permission, so whether it was readable is reported for the whole scan
 * ({@link #encryptionStatus()}), and a tenant that has not granted it sees "permission needed".
 */
final class AwsS3ExposureReader {
    static final String POLICY_STATUS = "s3:GetBucketPolicyStatus";
    static final String POLICY = "s3:GetBucketPolicy";
    static final String ACL = "s3:GetBucketAcl";
    static final String BUCKET_BLOCK = "s3:GetBucketPublicAccessBlock";
    static final String ACCOUNT_BLOCK = "s3:GetAccountPublicAccessBlock";
    static final String ENCRYPTION = "s3:GetEncryptionConfiguration";
    private static final Pattern OBJECT_RESOURCE = Pattern.compile("arn:[a-z-]+:s3:::(.+)");
    private static final Set<String> PUBLIC_GROUPS = Set.of(
            "http://acs.amazonaws.com/groups/global/AllUsers",
            "http://acs.amazonaws.com/groups/global/AuthenticatedUsers");
    private static final Pattern ACCOUNT = Pattern.compile("(?:arn:[a-z0-9-]+:(?:iam|sts)::)?(\\d{12})(?::.*)?");
    /** The sanitizer rejects longer lists, so a longer one is recorded as incomplete instead. */
    private static final int MAX_EXTERNAL_ACCOUNTS = 100;

    private final S3Client s3;
    private final S3ControlClient control;
    private final String accountId;
    private final ObjectMapper mapper;
    private Block accountBlock;
    private boolean accountBlockDenied;
    private boolean accountBlockRead;
    private boolean encryptionDenied;
    private boolean encryptionFailed;

    AwsS3ExposureReader(S3Client s3, S3ControlClient control, String accountId, ObjectMapper mapper) {
        this.s3 = s3;
        this.control = control;
        this.accountId = accountId;
        this.mapper = mapper;
    }

    BucketExposure read(String bucket, String bucketOwnerAccountId) {
        Set<String> unread = new TreeSet<>();
        String owner = bucketOwnerAccountId == null || bucketOwnerAccountId.isBlank() ? accountId : bucketOwnerAccountId;
        Boolean policyPublic = attempt(POLICY_STATUS, unread, () -> orWhenMissing("NoSuchBucketPolicy",
                () -> Boolean.TRUE.equals(s3.getBucketPolicyStatus(GetBucketPolicyStatusRequest.builder()
                        .bucket(bucket).build()).policyStatus().isPublic()), false));
        Acl acl = attempt(ACL, unread, () -> {
            var value = s3.getBucketAcl(GetBucketAclRequest.builder().bucket(bucket).build());
            String ownerId = value.owner() == null ? null : value.owner().id();
            return new Acl(value.grants().stream().anyMatch(grant -> grant.grantee() != null
                            && grant.grantee().uri() != null
                            && PUBLIC_GROUPS.contains(grant.grantee().uri())),
                    value.grants().stream().anyMatch(grant -> grant.grantee() != null
                            && grant.grantee().id() != null && !grant.grantee().id().equals(ownerId)));
        });
        Boolean aclPublic = acl == null ? null : acl.publicGrant();
        Block bucketBlock = attempt(BUCKET_BLOCK, unread, () -> orWhenMissing("NoSuchPublicAccessBlockConfiguration",
                () -> {
                    var value = s3.getPublicAccessBlock(GetPublicAccessBlockRequest.builder().bucket(bucket).build())
                            .publicAccessBlockConfiguration();
                    return new Block(on(value.blockPublicAcls()), on(value.ignorePublicAcls()),
                            on(value.blockPublicPolicy()), on(value.restrictPublicBuckets()));
                }, Block.OFF));
        // The connector can read only its own account's setting, not another bucket owner's.
        Block account = accountId.equals(owner) ? accountBlock(unread) : null;
        // No bucket policy names no other account and does not refuse unencrypted connections.
        Policy policy = attempt(POLICY, unread, () -> orWhenMissing("NoSuchBucketPolicy",
                () -> policy(s3.getBucketPolicy(GetBucketPolicyRequest.builder().bucket(bucket).build()).policy(),
                        owner, bucket), new Policy(new External(Set.of(), true), false)));
        External external = policy == null ? null : policy.external();
        Encryption encryption = encryption(bucket, unread);

        Map<String, Object> attributes = new LinkedHashMap<>();
        put(attributes, "public", policyPublic);
        put(attributes, "publicContentAccess", policyPublic);
        put(attributes, "publicAclGranted", aclPublic);
        put(attributes, "s3EffectiveBlockPublicAccessIncomplete", incomplete(bucketBlock, account));
        put(attributes, "effectivePublicAccess", or(
                and(policyPublic, not(either(bucketBlock, account, Block::restrictBuckets))),
                and(aclPublic, not(either(bucketBlock, account, Block::ignoreAcls)))));
        put(attributes, "s3TlsEnforced", policy == null ? null : policy.tlsEnforced());
        if (encryption != null) {
            attributes.put("s3DefaultEncryptionConfigured", encryption.configured());
            attributes.put("s3CustomerManagedKeyConfigured", encryption.customerManagedKey());
        }
        if (external != null) {
            attributes.put("externalAccountIds", List.copyOf(external.accounts()));
            // An access list names another owner by an ID that is not an account number, so it cannot be listed.
            attributes.put("externalAccountsComplete", external.complete() && acl != null && !acl.otherOwner());
        }
        return new BucketExposure(policyPublic, attributes, List.copyOf(unread));
    }

    private Block accountBlock(Set<String> unread) {
        if (!accountBlockRead) {
            Set<String> failed = new TreeSet<>();
            accountBlock = attempt(ACCOUNT_BLOCK, failed, () -> orWhenMissing("NoSuchPublicAccessBlockConfiguration",
                    () -> {
                        var value = control.getPublicAccessBlock(request -> request.accountId(accountId))
                                .publicAccessBlockConfiguration();
                        return new Block(on(value.blockPublicAcls()), on(value.ignorePublicAcls()),
                                on(value.blockPublicPolicy()), on(value.restrictPublicBuckets()));
                    }, Block.OFF));
            accountBlockDenied = !failed.isEmpty();
            accountBlockRead = true;
        }
        if (accountBlockDenied) unread.add(ACCOUNT_BLOCK);
        return accountBlock;
    }

    /**
     * COMPLETE when every bucket's default encryption was read, UNAUTHORIZED when AWS refused any of those reads
     * (the customer has not granted s3:GetEncryptionConfiguration), ERROR when a read failed for another reason.
     */
    ScopeStatus encryptionStatus() {
        return encryptionDenied ? ScopeStatus.UNAUTHORIZED : encryptionFailed ? ScopeStatus.ERROR : ScopeStatus.COMPLETE;
    }

    /**
     * Default encryption. A key of your own is an aws:kms (or aws:kms:dsse) rule that names a key other than the AWS
     * managed aws/s3 key. A bucket with no rule is reported as unencrypted, although S3 has encrypted new objects with
     * its own key since January 2023.
     */
    private Encryption encryption(String bucket, Set<String> unread) {
        try {
            return orWhenMissing("ServerSideEncryptionConfigurationNotFoundError", () -> {
                var rules = s3.getBucketEncryption(GetBucketEncryptionRequest.builder().bucket(bucket).build())
                        .serverSideEncryptionConfiguration().rules();
                boolean configured = false;
                boolean ownKey = false;
                for (var rule : rules) {
                    var defaults = rule.applyServerSideEncryptionByDefault();
                    if (defaults == null || defaults.sseAlgorithmAsString() == null) continue;
                    configured = true;
                    String key = defaults.kmsMasterKeyID();
                    ownKey |= defaults.sseAlgorithmAsString().startsWith("aws:kms") && key != null && !key.isBlank()
                            && !key.endsWith("alias/aws/s3");
                }
                return new Encryption(configured, ownKey);
            }, new Encryption(false, false));
        } catch (AiGridProviderCallCounter.ProviderCallBudgetExceededException ex) {
            throw ex;
        } catch (AwsServiceException ex) {
            unread.add(ENCRYPTION);
            String code = ex.awsErrorDetails() == null ? "" : ex.awsErrorDetails().errorCode();
            if (ex.statusCode() == 403 || "AccessDenied".equalsIgnoreCase(code)) encryptionDenied = true;
            else encryptionFailed = true;
            return null;
        } catch (RuntimeException ex) {
            unread.add(ENCRYPTION);
            encryptionFailed = true;
            return null;
        }
    }

    private Policy policy(String body, String owner, String bucket) {
        JsonNode statements;
        try {
            statements = mapper.readTree(body).path("Statement");
        } catch (Exception ex) {
            throw new IllegalStateException("Unable to resolve S3 policy evidence", ex);
        }
        return new Policy(externalAccounts(statements, owner), refusesInsecureTransport(statements, bucket));
    }

    /**
     * True when a statement denies everyone every S3 action on the bucket's objects over a connection that is not
     * encrypted (the documented aws:SecureTransport=false pattern). A narrower statement is not counted.
     */
    static boolean refusesInsecureTransport(JsonNode statements, String bucket) {
        for (JsonNode statement : each(statements)) {
            if (!"Deny".equalsIgnoreCase(statement.path("Effect").asText())) continue;
            JsonNode principal = statement.path("Principal");
            boolean everyone = "*".equals(principal.asText()) || principal.isObject()
                    && textValues(principal.path("AWS")).contains("*");
            boolean allActions = textValues(statement.path("Action")).stream()
                    .anyMatch(action -> "*".equals(action) || "s3:*".equalsIgnoreCase(action));
            boolean objects = textValues(statement.path("Resource")).stream().anyMatch(resource -> {
                if ("*".equals(resource)) return true;
                Matcher match = OBJECT_RESOURCE.matcher(resource);
                if (!match.matches()) return false;
                String target = match.group(1);
                return "*".equals(target) || (bucket + "/*").equals(target) || (bucket + "*").equals(target);
            });
            boolean insecure = false;
            for (String operator : List.of("Bool", "BoolIfExists")) {
                var fields = statement.path("Condition").path(operator).fields();
                while (fields.hasNext()) {
                    var entry = fields.next();
                    if ("aws:SecureTransport".equalsIgnoreCase(entry.getKey())) {
                        insecure |= textValues(entry.getValue()).stream().anyMatch("false"::equalsIgnoreCase);
                    }
                }
            }
            if (everyone && allActions && objects && insecure) return true;
        }
        return false;
    }

    private static List<String> textValues(JsonNode node) {
        List<String> values = new ArrayList<>();
        for (JsonNode value : each(node)) if (value.isValueNode()) values.add(value.asText());
        return values;
    }

    /** Lists other accounts that an Allow statement names. Complete is false when someone else may be allowed too. */
    private External externalAccounts(JsonNode statements, String owner) {
        Set<String> accounts = new TreeSet<>();
        boolean complete = !statements.isMissingNode();
        for (JsonNode statement : each(statements)) {
            if (!"Allow".equalsIgnoreCase(statement.path("Effect").asText())) continue;
            JsonNode principal = statement.path("Principal");
            if (!principal.isObject()) {
                complete = false;
                continue;
            }
            var fields = principal.fields();
            while (fields.hasNext()) {
                var entry = fields.next();
                if ("Service".equals(entry.getKey())) continue;
                for (JsonNode value : each(entry.getValue())) {
                    Matcher match = ACCOUNT.matcher(value.asText());
                    if (!"AWS".equals(entry.getKey()) || !match.matches()) complete = false;
                    else if (!owner.equals(match.group(1))) accounts.add(match.group(1));
                }
            }
        }
        if (accounts.size() > MAX_EXTERNAL_ACCOUNTS) {
            return new External(new TreeSet<>(new ArrayList<>(accounts).subList(0, MAX_EXTERNAL_ACCOUNTS)), false);
        }
        return new External(accounts, complete);
    }

    private static Iterable<JsonNode> each(JsonNode node) {
        return node.isArray() ? node : node.isMissingNode() ? List.of() : List.of(node);
    }

    private static <T> T attempt(String permission, Set<String> unread, Supplier<T> read) {
        try {
            return read.get();
        } catch (AiGridProviderCallCounter.ProviderCallBudgetExceededException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            unread.add(permission);
            return null;
        }
    }

    /** A missing setting is a real answer; any other error, such as a missing bucket, is not. */
    private static <T> T orWhenMissing(String code, Supplier<T> read, T missing) {
        try {
            return read.get();
        } catch (AwsServiceException ex) {
            if (ex.statusCode() == 404 && ex.awsErrorDetails() != null
                    && code.equals(ex.awsErrorDetails().errorCode())) return missing;
            throw ex;
        }
    }

    private static Boolean incomplete(Block bucket, Block account) {
        Boolean all = and(and(either(bucket, account, Block::blockAcls), either(bucket, account, Block::ignoreAcls)),
                and(either(bucket, account, Block::blockPolicy), either(bucket, account, Block::restrictBuckets)));
        return not(all);
    }

    private static Boolean either(Block bucket, Block account, java.util.function.Predicate<Block> setting) {
        return or(bucket == null ? null : setting.test(bucket), account == null ? null : setting.test(account));
    }

    /** Three-valued logic: null means unknown. */
    private static Boolean or(Boolean left, Boolean right) {
        if (Boolean.TRUE.equals(left) || Boolean.TRUE.equals(right)) return true;
        return left == null || right == null ? null : Boolean.FALSE;
    }

    private static Boolean and(Boolean left, Boolean right) {
        return not(or(not(left), not(right)));
    }

    private static Boolean not(Boolean value) {
        return value == null ? null : !value;
    }

    private static boolean on(Boolean value) {
        return Boolean.TRUE.equals(value);
    }

    private static void put(Map<String, Object> attributes, String key, Object value) {
        if (value != null) attributes.put(key, value);
    }

    record BucketExposure(Boolean policyPublic, Map<String, Object> attributes, List<String> unreadPermissions) { }

    private record Acl(boolean publicGrant, boolean otherOwner) { }

    private record External(Set<String> accounts, boolean complete) { }

    private record Policy(External external, boolean tlsEnforced) { }

    private record Encryption(boolean configured, boolean customerManagedKey) { }

    private record Block(boolean blockAcls, boolean ignoreAcls, boolean blockPolicy, boolean restrictBuckets) {
        private static final Block OFF = new Block(false, false, false, false);
    }
}
