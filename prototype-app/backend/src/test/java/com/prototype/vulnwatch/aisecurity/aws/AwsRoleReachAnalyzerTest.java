package com.prototype.vulnwatch.aisecurity.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AwsRoleReachAnalyzerTest {
    private static final String ACCOUNT = "111122223333";
    private static final String ADMIN = "arn:aws:iam::111122223333:role/admin";
    private static final String READER = "arn:aws:iam::111122223333:role/reader";
    private final AwsRoleReachAnalyzer analyzer = new AwsRoleReachAnalyzer(new ObjectMapper());

    @Test
    void otherAccountsAreReachedOnlyThroughNamedOrAnyAccountAccess() {
        assertEquals(false, reach(allow("s3:GetObject", "arn:aws:s3:::bucket")));
        assertEquals(false, reach(allow("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-1:111122223333:secret:x")));
        assertEquals(true, reach(allow("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-1:999988887777:secret:x")));
        assertEquals(true, reach(allow("sts:AssumeRole", "arn:aws:iam::999988887777:role/r")));
        assertEquals(true, reach(allow("sts:Assume*", "arn:aws:iam::*:role/r")));
        assertEquals(true, reach(allow("sts:AssumeRole", "*")));
        assertEquals(false, reach(allow("logs:PutLogEvents", "*")));
        assertEquals(false, reach(allow("ecr:BatchGetImage", "arn:aws:ecr:us-east-1:763104351884:repository/x")),
                "Shared AWS image accounts are normal");
        assertEquals(false, reach(allow("iam:GetPolicy", "arn:aws:iam::aws:policy/ReadOnlyAccess")));
    }

    @Test
    void powerfulRolesAreEveryRoleOrAnAdministrator() {
        assertEquals(false, powerful(allow("iam:GetRole", "*")));
        assertEquals(true, powerful(allow("iam:PassRole", "*")));
        assertEquals(true, powerful(allow("iam:*", "arn:aws:iam::111122223333:role/*")));
        assertEquals(true, powerful(allow("*", "*")));
        assertEquals(true, powerful(allow("iam:PassRole", ADMIN)));
        assertEquals(false, powerful(allow("iam:PassRole", READER)));
        assertNull(powerful(allow("iam:PassRole", "arn:aws:iam::111122223333:role/denied")), "An unread role is unknown");
        assertNull(powerful(allow("iam:PassRole", "arn:aws:iam::111122223333:role/team-*")));
        assertNull(powerful(allow("sts:AssumeRole", "arn:aws:iam::999988887777:role/r")));
        assertEquals(true, powerful(allow("iam:PassRole", READER), allow("sts:AssumeRole", "*")));
    }

    @Test
    void aConditionOrExcludedListIsUnknownNeverSafe() {
        String conditional = "{\"Statement\":{\"Effect\":\"Allow\",\"Action\":[\"iam:PassRole\",\"sts:AssumeRole\"],\"Resource\":\"*\","
                + "\"Condition\":{\"StringEquals\":{\"iam:PassedToService\":\"sagemaker.amazonaws.com\"}}}}";
        String excluded = "{\"Statement\":[{\"Effect\":\"Allow\",\"NotAction\":\"iam:*\",\"Resource\":\"*\"}]}";
        for (String document : List.of(conditional, excluded)) {
            assertNull(reach(document));
            assertNull(powerful(document));
        }
        assertEquals(true, reach(conditional, allow("sts:AssumeRole", "*")), "Clear evidence beats unknown");
    }

    private Boolean reach(String... documents) {
        return analyzer.reachesOtherAccounts(List.of(documents), ACCOUNT);
    }

    private Boolean powerful(String... documents) {
        Map<String, List<String>> roles = Map.of(ADMIN, List.of(allow("*", "*")), READER, List.of(allow("s3:GetObject", "*")));
        return analyzer.canUsePowerfulRole(List.of(documents), ACCOUNT, roles::get);
    }

    private static String allow(String action, String resource) {
        return "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"" + action + "\",\"Resource\":\"" + resource + "\"}]}";
    }
}
