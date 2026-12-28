package com.prototype.vulnwatch.aisecurity.aws;

import com.prototype.vulnwatch.aisecurity.service.AiGridProviderCallCounter;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import software.amazon.awssdk.services.lambda.LambdaClient;
import software.amazon.awssdk.services.lambda.model.FunctionUrlAuthType;
import software.amazon.awssdk.services.lambda.model.GetFunctionUrlConfigRequest;
import software.amazon.awssdk.services.lambda.model.ResourceNotFoundException;

/**
 * Reads whether a Lambda function has a URL and how callers log in to it. Each function is read once per region pass,
 * in its own region, whichever agent or gateway uses it. A function in another account is never read, so its login
 * stays unknown instead of looking absent.
 */
final class AwsLambdaUrlReader implements AutoCloseable {
    private static final Pattern FUNCTION = Pattern.compile(
            "arn:[a-z-]+:lambda:([a-z0-9-]+):(\\d{12}):function:([^:]+)(?::([^:]+))?");

    private final Function<String, LambdaClient> clientForRegion;
    private final String accountId;
    private final Map<String, LambdaClient> clients = new HashMap<>();
    private final Map<String, Result> results = new HashMap<>();

    AwsLambdaUrlReader(Function<String, LambdaClient> clientForRegion, String accountId) {
        this.clientForRegion = clientForRegion;
        this.accountId = accountId;
    }

    Result read(String lambdaArn) {
        return results.computeIfAbsent(lambdaArn, this::readUncached);
    }

    /** The function's name as shown to people: the part of the ARN after {@code function:}, with its alias or version. */
    static String functionName(String lambdaArn) {
        Matcher arn = FUNCTION.matcher(lambdaArn);
        if (!arn.matches()) return lambdaArn.substring(lambdaArn.lastIndexOf(':') + 1);
        return arn.group(4) == null ? arn.group(3) : arn.group(3) + ":" + arn.group(4);
    }

    private Result readUncached(String lambdaArn) {
        Matcher arn = FUNCTION.matcher(lambdaArn);
        if (!arn.matches() || !accountId.equals(arn.group(2))) return new Result(null, null);
        try {
            LambdaClient client = clients.computeIfAbsent(arn.group(1), clientForRegion);
            String authType = authType(client, arn.group(3), null);
            // An alias can have a URL of its own; a numbered version cannot.
            String qualifier = arn.group(4);
            if (qualifier != null && !qualifier.matches("\\d+|\\$LATEST")
                    && !FunctionUrlAuthType.NONE.toString().equals(authType)) {
                String alias = authType(client, arn.group(3), qualifier);
                if (!"ABSENT".equals(alias)) authType = alias;
            }
            return new Result(authType, null);
        } catch (AiGridProviderCallCounter.ProviderCallBudgetExceededException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            return new Result(null, ex);
        }
    }

    private static String authType(LambdaClient client, String name, String qualifier) {
        try {
            return client.getFunctionUrlConfig(GetFunctionUrlConfigRequest.builder()
                    .functionName(name).qualifier(qualifier).build()).authTypeAsString();
        } catch (ResourceNotFoundException ex) {
            return "ABSENT";
        }
    }

    @Override
    public void close() {
        clients.values().forEach(LambdaClient::close);
    }

    /** {@code authType} is null when it was not read; {@code failure} says why, or is null for another account's function. */
    record Result(String authType, RuntimeException failure) {
        Map<String, Object> attributes(String lambdaArn) {
            Map<String, Object> attributes = new LinkedHashMap<>();
            attributes.put("lambdaArn", lambdaArn);
            if (authType != null) attributes.put("functionUrlAuthType", authType);
            return attributes;
        }
    }
}
