package com.prototype.vulnwatch.aisecurity.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityMetadataSanitizer;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.GetBucketAclRequest;
import software.amazon.awssdk.services.s3.model.GetBucketAclResponse;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionResponse;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import software.amazon.awssdk.services.s3.model.GetBucketPolicyRequest;
import software.amazon.awssdk.services.s3.model.GetBucketPolicyResponse;
import software.amazon.awssdk.services.s3.model.GetBucketPolicyStatusRequest;
import software.amazon.awssdk.services.s3.model.GetBucketPolicyStatusResponse;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3control.S3ControlClient;
import software.amazon.awssdk.services.s3control.model.S3ControlException;

class AwsS3ExposureReaderTest {
    private static final String ACCOUNT = "111122223333";
    private static final String ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers";
    private final S3Client s3 = mock(S3Client.class);
    private final S3ControlClient control = mock(S3ControlClient.class);
    private final AwsS3ExposureReader reader = new AwsS3ExposureReader(s3, control, ACCOUNT, new ObjectMapper());

    @BeforeEach
    void privateBucketWithNoBlocks() {
        when(s3.getBucketPolicyStatus(any(GetBucketPolicyStatusRequest.class))).thenThrow(s3Error(404, "NoSuchBucketPolicy"));
        when(s3.getBucketPolicy(any(GetBucketPolicyRequest.class))).thenThrow(s3Error(404, "NoSuchBucketPolicy"));
        when(s3.getPublicAccessBlock(any(GetPublicAccessBlockRequest.class)))
                .thenThrow(s3Error(404, "NoSuchPublicAccessBlockConfiguration"));
        when(s3.getBucketAcl(any(GetBucketAclRequest.class))).thenReturn(GetBucketAclResponse.builder().build());
        when(s3.getBucketEncryption(any(GetBucketEncryptionRequest.class)))
                .thenThrow(s3Error(404, "ServerSideEncryptionConfigurationNotFoundError"));
        accountBlock(false);
    }

    @Test
    void onlyADenyOfUnencryptedConnectionsForEveryoneOnTheObjectsEnforcesTls() {
        assertEquals(false, read().get("s3TlsEnforced"), "No bucket policy refuses nothing");
        statement("\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\","
                + "\"Resource\":[\"arn:aws:s3:::bucket\",\"arn:aws:s3:::bucket/*\"],"
                + "\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}");
        assertEquals(true, read().get("s3TlsEnforced"));
        statement("\"Effect\":\"Deny\",\"Principal\":{\"AWS\":\"*\"},\"Action\":[\"s3:*\"],"
                + "\"Resource\":\"arn:aws:s3:::bucket/*\",\"Condition\":{\"BoolIfExists\":{\"aws:SecureTransport\":false}}");
        assertEquals(true, read().get("s3TlsEnforced"));
        // Narrower statements do not refuse every unencrypted request.
        statement("\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\","
                + "\"Resource\":\"arn:aws:s3:::bucket/*\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}");
        assertEquals(false, read().get("s3TlsEnforced"));
        statement("\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\","
                + "\"Resource\":\"arn:aws:s3:::bucket\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}");
        assertEquals(false, read().get("s3TlsEnforced"), "The bucket alone is not its objects");
        statement("\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:*\","
                + "\"Resource\":\"arn:aws:s3:::bucket/*\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"true\"}}");
        assertEquals(false, read().get("s3TlsEnforced"));
        when(s3.getBucketPolicy(any(GetBucketPolicyRequest.class))).thenThrow(s3Error(403, "AccessDenied"));
        assertFalse(read().containsKey("s3TlsEnforced"), "An unread policy is unknown");
    }

    @Test
    void onlyAKmsKeyOfYourOwnIsACustomerManagedKey() {
        Map<String, Object> none = read();
        assertEquals(false, none.get("s3DefaultEncryptionConfigured"));
        assertEquals(false, none.get("s3CustomerManagedKeyConfigured"));
        encryption("AES256", null);
        assertEquals(true, read().get("s3DefaultEncryptionConfigured"));
        assertEquals(false, read().get("s3CustomerManagedKeyConfigured"));
        encryption("aws:kms", null);
        assertEquals(false, read().get("s3CustomerManagedKeyConfigured"), "No key named is the AWS managed key");
        encryption("aws:kms", "arn:aws:kms:us-east-1:111122223333:alias/aws/s3");
        assertEquals(false, read().get("s3CustomerManagedKeyConfigured"));
        encryption("aws:kms", "arn:aws:kms:us-east-1:111122223333:key/abc");
        assertEquals(true, read().get("s3CustomerManagedKeyConfigured"));
        encryption("aws:kms:dsse", "arn:aws:kms:us-east-1:111122223333:key/abc");
        assertEquals(true, read().get("s3CustomerManagedKeyConfigured"));
        assertEquals(ScopeStatus.COMPLETE, reader.encryptionStatus());
    }

    @Test
    void aDeniedEncryptionReadIsPermissionNeededNotUnencrypted() {
        when(s3.getBucketEncryption(any(GetBucketEncryptionRequest.class))).thenThrow(s3Error(403, "AccessDenied"));
        var result = reader.read("bucket", null);
        assertFalse(result.attributes().containsKey("s3CustomerManagedKeyConfigured"));
        assertFalse(result.attributes().containsKey("s3DefaultEncryptionConfigured"));
        assertTrue(result.unreadPermissions().contains(AwsS3ExposureReader.ENCRYPTION));
        assertEquals(ScopeStatus.UNAUTHORIZED, reader.encryptionStatus());

        AwsS3ExposureReader failing = new AwsS3ExposureReader(s3, control, ACCOUNT, new ObjectMapper());
        when(s3.getBucketEncryption(any(GetBucketEncryptionRequest.class))).thenThrow(s3Error(500, "InternalError"));
        failing.read("bucket", null);
        assertEquals(ScopeStatus.ERROR, failing.encryptionStatus());
    }

    @Test
    void fullBlockPassesAndNoBlockFails() {
        Map<String, Object> open = read();
        assertEquals(true, open.get("s3EffectiveBlockPublicAccessIncomplete"));
        assertEquals(false, open.get("effectivePublicAccess"));

        bucketBlock(true, true, true, true);
        assertEquals(false, read().get("s3EffectiveBlockPublicAccessIncomplete"));
    }

    @Test
    void bucketAndAccountSettingsCombine() {
        bucketBlock(true, true, false, false);
        assertEquals(true, read().get("s3EffectiveBlockPublicAccessIncomplete"));

        AwsS3ExposureReader blockedAccount = new AwsS3ExposureReader(s3, control, ACCOUNT, new ObjectMapper());
        accountBlock(true);
        assertEquals(false, blockedAccount.read("bucket", null).attributes().get("s3EffectiveBlockPublicAccessIncomplete"));
    }

    @Test
    void publicPolicyOrAclIsPublicUnlessTheMatchingBlockIsOn() {
        publicPolicy();
        assertEquals(true, read().get("effectivePublicAccess"));
        bucketBlock(false, false, false, true);
        assertEquals(false, read().get("effectivePublicAccess"));

        publicAcl();
        assertEquals(true, read().get("effectivePublicAccess"), "A policy block does not stop a public ACL");
        bucketBlock(false, true, false, true);
        Map<String, Object> blocked = read();
        assertEquals(false, blocked.get("effectivePublicAccess"));
        assertEquals(true, blocked.get("publicAclGranted"), "The risky grant is still recorded");
    }

    @Test
    void deniedReadsLeaveTheAnswerUnknownInsteadOfSafe() {
        S3Exception denied = s3Error(403, "AccessDenied");
        when(s3.getBucketPolicyStatus(any(GetBucketPolicyStatusRequest.class))).thenThrow(denied);
        when(s3.getBucketPolicy(any(GetBucketPolicyRequest.class))).thenThrow(denied);
        when(s3.getPublicAccessBlock(any(GetPublicAccessBlockRequest.class))).thenThrow(denied);
        when(s3.getBucketAcl(any(GetBucketAclRequest.class))).thenThrow(denied);
        when(s3.getBucketEncryption(any(GetBucketEncryptionRequest.class))).thenThrow(denied);
        when(control.getPublicAccessBlock(anyRequest())).thenThrow(S3ControlException.builder().statusCode(403).build());

        var result = reader.read("bucket", null);

        assertNull(result.policyPublic());
        assertTrue(result.attributes().isEmpty(), () -> result.attributes().toString());
        assertEquals(List.of(AwsS3ExposureReader.ACCOUNT_BLOCK, AwsS3ExposureReader.ACL, AwsS3ExposureReader.POLICY,
                AwsS3ExposureReader.POLICY_STATUS, AwsS3ExposureReader.BUCKET_BLOCK, AwsS3ExposureReader.ENCRYPTION)
                .stream().sorted().toList(),
                result.unreadPermissions());
    }

    @Test
    void aFullBlockOnOneSideIsEnoughWhenTheOtherIsDenied() {
        when(control.getPublicAccessBlock(anyRequest())).thenThrow(S3ControlException.builder().statusCode(403).build());
        bucketBlock(true, true, true, true);
        assertEquals(false, read().get("s3EffectiveBlockPublicAccessIncomplete"));

        bucketBlock(true, true, true, false);
        assertFalse(read().containsKey("s3EffectiveBlockPublicAccessIncomplete"));
        verify(control, times(1)).getPublicAccessBlock(anyRequest());
    }

    @Test
    void aMissingBucketIsUnknownNotPrivate() {
        S3Exception gone = s3Error(404, "NoSuchBucket");
        when(s3.getBucketPolicyStatus(any(GetBucketPolicyStatusRequest.class))).thenThrow(gone);
        when(s3.getPublicAccessBlock(any(GetPublicAccessBlockRequest.class))).thenThrow(gone);

        Map<String, Object> result = read();

        assertFalse(result.containsKey("public"));
        assertFalse(result.containsKey("effectivePublicAccess"));
        assertFalse(result.containsKey("s3EffectiveBlockPublicAccessIncomplete"));
    }

    @Test
    void anotherOwnersAccountBlockIsNeverAssumed() {
        Map<String, Object> result = reader.read("bucket", "999988887777").attributes();

        assertFalse(result.containsKey("s3EffectiveBlockPublicAccessIncomplete"));
        verify(control, times(0)).getPublicAccessBlock(anyRequest());
    }

    @Test
    void listsOtherAccountsAndSaysWhenTheListIsNotComplete() {
        Map<String, Object> none = read();
        assertEquals(List.of(), none.get("externalAccountIds"));
        assertEquals(true, none.get("externalAccountsComplete"));

        policy("{\"AWS\":[\"arn:aws:iam::999988887777:role/r\",\"111122223333\",\"444455556666\"],\"Service\":\"s3.amazonaws.com\"}");
        Map<String, Object> named = read();
        assertEquals(List.of("444455556666", "999988887777"), named.get("externalAccountIds"));
        assertEquals(true, named.get("externalAccountsComplete"));

        policy("\"*\"");
        assertEquals(false, read().get("externalAccountsComplete"));
        policy("{\"Federated\":\"example\"}");
        assertEquals(false, read().get("externalAccountsComplete"));
    }

    @Test
    void anotherOwnerInTheAccessListOrAnUnreadListIsNotComplete() {
        when(s3.getBucketAcl(any(GetBucketAclRequest.class))).thenReturn(GetBucketAclResponse.builder()
                .owner(owner -> owner.id("me")).grants(grant -> grant.grantee(g -> g.id("me").type("CanonicalUser"))).build());
        assertEquals(true, read().get("externalAccountsComplete"));
        assertEquals(false, read().get("publicAclGranted"), "A normal owner grant must be readable");
        when(s3.getBucketAcl(any(GetBucketAclRequest.class))).thenReturn(GetBucketAclResponse.builder()
                .owner(owner -> owner.id("me")).grants(grant -> grant.grantee(g -> g.id("other").type("CanonicalUser"))).build());
        assertEquals(false, read().get("externalAccountsComplete"));
        when(s3.getBucketAcl(any(GetBucketAclRequest.class))).thenThrow(s3Error(403, "AccessDenied"));
        assertEquals(false, read().get("externalAccountsComplete"));
    }

    @Test
    void everyValueSurvivesTheStorageSanitizer() {
        Map<String, Object> result = read();
        assertEquals(result, new AiSecurityMetadataSanitizer().sanitize("AWS", "AWS_S3_BUCKET", result).attributes());
    }

    private Map<String, Object> read() {
        return reader.read("bucket", null).attributes();
    }

    private void publicPolicy() {
        org.mockito.Mockito.doReturn(GetBucketPolicyStatusResponse.builder().policyStatus(p -> p.isPublic(true)).build())
                .when(s3).getBucketPolicyStatus(any(GetBucketPolicyStatusRequest.class));
    }

    private void publicAcl() {
        when(s3.getBucketAcl(any(GetBucketAclRequest.class))).thenReturn(GetBucketAclResponse.builder()
                .grants(g -> g.grantee(e -> e.uri(ALL_USERS)).permission("READ")).build());
    }

    private void policy(String principal) {
        org.mockito.Mockito.doReturn(GetBucketPolicyResponse.builder().policy("{\"Statement\":[{\"Effect\":\"Allow\","
                        + "\"Principal\":" + principal + ",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}").build())
                .when(s3).getBucketPolicy(any(GetBucketPolicyRequest.class));
    }

    private void statement(String statement) {
        org.mockito.Mockito.doReturn(GetBucketPolicyResponse.builder().policy("{\"Statement\":[{" + statement + "}]}").build())
                .when(s3).getBucketPolicy(any(GetBucketPolicyRequest.class));
    }

    private void encryption(String algorithm, String key) {
        org.mockito.Mockito.doReturn(GetBucketEncryptionResponse.builder().serverSideEncryptionConfiguration(c -> c.rules(
                        rule -> rule.applyServerSideEncryptionByDefault(d -> d.sseAlgorithm(algorithm).kmsMasterKeyID(key)))).build())
                .when(s3).getBucketEncryption(any(GetBucketEncryptionRequest.class));
    }

    private void bucketBlock(boolean blockAcls, boolean ignoreAcls, boolean blockPolicy, boolean restrict) {
        org.mockito.Mockito.doReturn(GetPublicAccessBlockResponse.builder().publicAccessBlockConfiguration(c -> c
                        .blockPublicAcls(blockAcls).ignorePublicAcls(ignoreAcls)
                        .blockPublicPolicy(blockPolicy).restrictPublicBuckets(restrict)).build())
                .when(s3).getPublicAccessBlock(any(GetPublicAccessBlockRequest.class));
    }

    private void accountBlock(boolean on) {
        org.mockito.Mockito.doReturn(software.amazon.awssdk.services.s3control.model.GetPublicAccessBlockResponse.builder()
                        .publicAccessBlockConfiguration(c -> c.blockPublicAcls(on).ignorePublicAcls(on)
                                .blockPublicPolicy(on).restrictPublicBuckets(on)).build())
                .when(control).getPublicAccessBlock(anyRequest());
    }

    @SuppressWarnings("unchecked") // Mockito cannot express the SDK's generic builder consumer.
    private static Consumer<software.amazon.awssdk.services.s3control.model.GetPublicAccessBlockRequest.Builder> anyRequest() {
        return any(Consumer.class);
    }

    private static S3Exception s3Error(int status, String code) {
        return (S3Exception) S3Exception.builder().statusCode(status).message(code)
                .awsErrorDetails(AwsErrorDetails.builder().errorCode(code).build()).build();
    }
}
