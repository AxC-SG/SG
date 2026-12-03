package com.prototype.vulnwatch.aisecurity.aws;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Says what a role's own policies make possible. True means possible, not proven: organization limits and the
 * other side's permissions are not read. Null means unknown, for example when a condition or NotAction decides it.
 */
final class AwsRoleReachAnalyzer {
    /** Services that hold data, secrets or rights. Shared image and layer accounts are left out on purpose. */
    private static final Set<String> SENSITIVE = Set.of("iam", "secretsmanager", "ssm", "kms", "dynamodb", "sqs", "sns");
    private static final Pattern ARN = Pattern.compile("arn:[a-z0-9*-]+:([a-z0-9-]+):[^:]*:([^:]*):(.*)");
    private static final int MAX_TARGETS = 10;
    private final ObjectMapper mapper;

    AwsRoleReachAnalyzer(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    /** True when a policy names a sensitive resource in another account, or a role in any account. */
    Boolean reachesOtherAccounts(List<String> documents, String accountId) {
        Boolean result = false;
        for (Allow allow : allows(documents)) {
            if (allow.complex()) {
                result = or(result, null);
                continue;
            }
            for (String resource : allow.resources()) {
                Matcher arn = ARN.matcher(resource);
                boolean named = arn.matches();
                boolean assume = allow.allows("sts", "AssumeRole");
                boolean anyRole = assume && ("*".equals(resource)
                        || named && arn.group(1).equals("iam") && arn.group(2).contains("*") && arn.group(3).startsWith("role"));
                boolean otherAccount = named && arn.group(2).matches("\\d{12}") && !arn.group(2).equals(accountId)
                        && SENSITIVE.contains(arn.group(1)) && allow.touches(arn.group(1));
                if (anyRole || otherAccount) result = or(result, allow.conditional() ? null : Boolean.TRUE);
            }
        }
        return result;
    }

    /** True when the role can pass or assume every role, or one that is an administrator. */
    Boolean canUsePowerfulRole(List<String> documents, String accountId, Function<String, List<String>> readRole) {
        Boolean result = false;
        Set<String> targets = new TreeSet<>();
        for (Allow allow : allows(documents)) {
            if (allow.complex()) {
                result = or(result, null);
                continue;
            }
            if (!allow.allows("iam", "PassRole") && !allow.allows("sts", "AssumeRole")) continue;
            for (String resource : allow.resources()) {
                Matcher arn = ARN.matcher(resource);
                if ("*".equals(resource) || arn.matches() && arn.group(1).equals("iam") && "role/*".equals(arn.group(3))) {
                    result = or(result, allow.conditional() ? null : Boolean.TRUE);
                } else if (arn.matches() && arn.group(1).equals("iam") && arn.group(3).startsWith("role/")) {
                    boolean readable = !allow.conditional() && !arn.group(3).contains("*") && accountId.equals(arn.group(2));
                    if (readable) targets.add(resource);
                    else result = or(result, null);
                } else if (!arn.matches()) {
                    result = or(result, null);
                }
            }
        }
        if (Boolean.TRUE.equals(result)) return true;
        if (targets.size() > MAX_TARGETS) result = or(result, null);
        for (String target : targets.stream().limit(MAX_TARGETS).toList()) {
            List<String> policies = readRole.apply(target);
            result = or(result, policies == null ? null : administrator(policies));
        }
        return result;
    }

    private Boolean administrator(List<String> documents) {
        Boolean result = false;
        for (Allow allow : allows(documents)) {
            if (allow.complex()) {
                result = or(result, null);
            } else if (allow.resources().contains("*") && (allow.actions().contains("*") || allow.actions().contains("iam:*"))) {
                result = or(result, allow.conditional() ? null : Boolean.TRUE);
            }
        }
        return result;
    }

    private List<Allow> allows(List<String> documents) {
        List<Allow> result = new ArrayList<>();
        for (String encoded : documents) {
            JsonNode statements;
            try {
                // IAM returns its documents percent-encoded, where a plus sign is a plus sign.
                statements = mapper.readTree(URLDecoder.decode(encoded.replace("+", "%2B"), StandardCharsets.UTF_8)).path("Statement");
            } catch (Exception ex) {
                throw new IllegalStateException("Unable to resolve IAM policy evidence", ex);
            }
            for (JsonNode statement : each(statements)) {
                if (!"Allow".equalsIgnoreCase(statement.path("Effect").asText())) continue;
                result.add(new Allow(texts(statement.path("Action"), true), texts(statement.path("Resource"), false),
                        statement.has("Condition") && !statement.path("Condition").isEmpty(),
                        statement.has("NotAction") || statement.has("NotResource")));
            }
        }
        return result;
    }

    private static List<String> texts(JsonNode node, boolean lower) {
        List<String> result = new ArrayList<>();
        for (JsonNode value : each(node)) result.add(lower ? value.asText().toLowerCase(Locale.ROOT) : value.asText());
        return result;
    }

    private static Iterable<JsonNode> each(JsonNode node) {
        return node.isArray() ? node : node.isMissingNode() ? List.of() : List.of(node);
    }

    private static Boolean or(Boolean left, Boolean right) {
        if (Boolean.TRUE.equals(left) || Boolean.TRUE.equals(right)) return true;
        return left == null || right == null ? null : Boolean.FALSE;
    }

    private record Allow(List<String> actions, List<String> resources, boolean conditional, boolean complex) {
        /** The permission check lists every quoted service:Action as one the scanner calls, so these stay split. */
        boolean allows(String service, String action) {
            String wanted = (service + ":" + action).toLowerCase(Locale.ROOT);
            return actions.stream().anyMatch(value -> wanted.matches(
                    ("\\Q" + value + "\\E").replace("*", "\\E.*\\Q").replace("?", "\\E.\\Q")));
        }

        boolean touches(String service) {
            String prefix = "iam".equals(service) ? "(iam|sts)" : Pattern.quote(service);
            return actions.stream().anyMatch(value -> value.startsWith("*") || value.matches(prefix + ":.*"));
        }
    }
}
