package com.prototype.vulnwatch.aisecurity.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.aws.AwsBedrockDiscoveryService.RoleReference;
import com.prototype.vulnwatch.aisecurity.aws.AwsBedrockDiscoveryService.ScopePayload;
import com.prototype.vulnwatch.aisecurity.model.AiSecurityContracts.ScopeStatus;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityDigestService;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.iam.model.GetRolePolicyRequest;
import software.amazon.awssdk.services.iam.model.GetRolePolicyResponse;
import software.amazon.awssdk.services.iam.model.GetRoleRequest;
import software.amazon.awssdk.services.iam.model.GetRoleResponse;
import software.amazon.awssdk.services.iam.model.IamException;
import software.amazon.awssdk.services.iam.model.ListAttachedRolePoliciesRequest;
import software.amazon.awssdk.services.iam.model.ListAttachedRolePoliciesResponse;
import software.amazon.awssdk.services.iam.model.ListRolePoliciesRequest;
import software.amazon.awssdk.services.iam.model.ListRolePoliciesResponse;
import software.amazon.awssdk.services.iam.model.Role;

class AwsRoleCollectionTest {
    private static final String ACCOUNT = "111122223333";
    private static final String RUNTIME_ROLE = "arn:aws:iam::111122223333:role/runtime";
    private static final String DOMAIN_ROLE = "arn:aws:iam::111122223333:role/domain";

    private final AwsBedrockDiscoveryService service = new AwsBedrockDiscoveryService(
            null, null, null, new ObjectMapper(), null, null, null, null, null, null,
            new AiSecurityDigestService("01234567890123456789012345678901", "v1", "", ""), false, 10_000);

    @Test
    void readsPermissionsForAgentCoreAndSageMakerRolesOncePerRole() {
        IamClient iam = readableIam();

        ScopePayload scope = service.roleScope(iam, ACCOUNT, List.of(
                new RoleReference("runtime-1", RUNTIME_ROLE, "ASSUMES_ROLE", "GetAgentRuntime", "roleArn"),
                new RoleReference("runtime-2", RUNTIME_ROLE, "ASSUMES_ROLE", "GetAgentRuntime", "roleArn"),
                new RoleReference("domain-1", DOMAIN_ROLE, "USES_EXECUTION_ROLE", "DescribeDomain", "executionRole")));

        assertEquals(ScopeStatus.COMPLETE, scope.status());
        assertEquals(List.of(RUNTIME_ROLE, DOMAIN_ROLE),
                scope.artifacts().stream().map(artifact -> artifact.providerResourceId()).toList());
        scope.artifacts().forEach(artifact -> {
            assertEquals("AWS_IAM_ROLE", artifact.nativeKind());
            assertEquals(true, artifact.attributes().get("iamWildcardActions"));
        });
        assertEquals(3, scope.relationships().size());
        verify(iam, times(2)).getRole(any(GetRoleRequest.class));
    }

    @Test
    void deniedRoleKeepsItsLinkButHasNoPermissionFacts() {
        IamClient iam = mock(IamClient.class);
        when(iam.listAttachedRolePolicies(any(ListAttachedRolePoliciesRequest.class)))
                .thenThrow(IamException.builder().statusCode(403).message("denied").build());

        ScopePayload scope = service.roleScope(iam, ACCOUNT, List.of(
                new RoleReference("runtime-1", RUNTIME_ROLE, "ASSUMES_ROLE", "GetAgentRuntime", "roleArn")));

        assertEquals(ScopeStatus.PARTIAL, scope.status());
        assertEquals(1, scope.relationships().size());
        assertFalse(scope.artifacts().get(0).attributes().containsKey("iamWildcardActions"));
        assertTrue(scope.diagnostics().get(0).missingPermissions().contains("iam:GetRole"));
    }

    @Test
    void mergingRegionsKeepsEveryRoleAndAnyFailure() {
        ScopePayload first = service.roleScope(readableIam(), ACCOUNT, List.of(
                new RoleReference("runtime-1", RUNTIME_ROLE, "ASSUMES_ROLE", "GetAgentRuntime", "roleArn")));
        IamClient denied = mock(IamClient.class);
        when(denied.listAttachedRolePolicies(any(ListAttachedRolePoliciesRequest.class)))
                .thenThrow(IamException.builder().statusCode(403).message("denied").build());
        ScopePayload second = service.roleScope(denied, ACCOUNT, List.of(
                new RoleReference("runtime-2", RUNTIME_ROLE, "ASSUMES_ROLE", "GetAgentRuntime", "roleArn"),
                new RoleReference("domain-1", DOMAIN_ROLE, "USES_EXECUTION_ROLE", "DescribeDomain", "executionRole")));

        ScopePayload merged = AwsBedrockDiscoveryService.mergeGlobal(first, second);

        assertEquals(2, merged.artifacts().size());
        assertEquals(3, merged.relationships().size());
        assertEquals(ScopeStatus.PARTIAL, merged.status());
        assertEquals(2, merged.diagnostics().size());
        var runtimeRole = merged.artifacts().stream()
                .collect(Collectors.toMap(artifact -> artifact.providerResourceId(), artifact -> artifact))
                .get(RUNTIME_ROLE);
        assertEquals(true, runtimeRole.attributes().get("iamWildcardActions"),
                "A failed second read must not erase permissions already read");
    }

    private static IamClient readableIam() {
        IamClient iam = mock(IamClient.class);
        when(iam.listAttachedRolePolicies(any(ListAttachedRolePoliciesRequest.class)))
                .thenReturn(ListAttachedRolePoliciesResponse.builder().build());
        when(iam.listRolePolicies(any(ListRolePoliciesRequest.class)))
                .thenReturn(ListRolePoliciesResponse.builder().policyNames("inline").isTruncated(false).build());
        when(iam.getRolePolicy(any(GetRolePolicyRequest.class))).thenReturn(GetRolePolicyResponse.builder()
                .policyDocument("{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:*\",\"Resource\":\"*\"}]}").build());
        when(iam.getRole(any(GetRoleRequest.class))).thenReturn(GetRoleResponse.builder().role(Role.builder()
                .assumeRolePolicyDocument("{\"Statement\":[]}").build()).build());
        return iam;
    }
}
