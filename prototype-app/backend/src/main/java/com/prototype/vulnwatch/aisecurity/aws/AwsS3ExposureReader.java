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
import software.amazon.awssdk.services.s3.model.GetBucketAclRequest;
import software.amazon.awssdk.services.s3.model.GetBucketPolicyRequest;
import software.amazon.awssdk.services.s3.model.GetBucketPolicyStatusRequest;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3control.S3ControlClient;

/**
 * Reads one bucket's public-access settings. A setting that cannot be read is left out, never recorded as
 * safe, so rules that need it report UNKNOWN. Policy bodies are read in memory and never stored.
 */
final class AwsS3ExposureReader {
    static final String POLICY_STATUS = "s3:GetBucketPolicyStatus";
    static final String POLICY = "s3:GetBucketPolicy";
    static final String ACL = "s3:GetBucketAcl";
    static final String BUCKET_BLOCK = "s3:GetBucketPublicAccessBlock";
    static final String ACCOUNT_BLOCK = "s3:GetAccountPublicAccessBlock";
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
        External external = attempt(POLICY, unread, () -> orWhenMissing("NoSuchBucketPolicy",
                () -> externalAccounts(s3.getBucketPolicy(GetBucketPolicyRequest.builder().bucket(bucket).build())
                        .policy(), owner), new External(Set.of(), true)));

        Map<String, Object> attributes = new LinkedHashMap<>();
        put(attributes, "public", policyPublic);
        put(attributes, "publicContentAccess", policyPublic);
        put(attributes, "publicAclGranted", aclPublic);
        put(attributes, "s3EffectiveBlockPublicAccessIncomplete", incomplete(bucketBlock, account));
        put(attributes, "effectivePublicAccess", or(
                and(policyPublic, not(either(bucketBlock, account, Block::restrictBuckets))),
                and(aclPublic, not(either(bucketBlock, account, Block::ignoreAcls)))));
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

    /** Lists other accounts that an Allow statement names. Complete is false when someone else may be allowed too. */
    private External externalAccounts(String policy, String owner) {
        JsonNode statements;
        try {
            statements = mapper.readTree(policy).path("Statement");
        } catch (Exception ex) {
            throw new IllegalStateException("Unable to resolve S3 policy evidence", ex);
        }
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

    private record Block(boolean blockAcls, boolean ignoreAcls, boolean blockPolicy, boolean restrictBuckets) {
        private static final Block OFF = new Block(false, false, false, false);
    }
}
