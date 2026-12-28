package com.prototype.vulnwatch.aisecurity.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.lambda.LambdaClient;
import software.amazon.awssdk.services.lambda.model.GetFunctionUrlConfigRequest;
import software.amazon.awssdk.services.lambda.model.GetFunctionUrlConfigResponse;
import software.amazon.awssdk.services.lambda.model.LambdaException;
import software.amazon.awssdk.services.lambda.model.ResourceNotFoundException;

class AwsLambdaUrlReaderTest {
    private static final String FUNCTION = "arn:aws:lambda:eu-west-1:111122223333:function:lookup";
    private final LambdaClient lambda = mock(LambdaClient.class);
    private final List<String> regions = new ArrayList<>();
    private final AwsLambdaUrlReader reader = new AwsLambdaUrlReader(region -> {
        regions.add(region);
        return lambda;
    }, "111122223333");

    @Test
    void readsEachFunctionOnceInItsOwnRegion() {
        urls(Map.of("lookup", "AWS_IAM"));

        assertEquals("AWS_IAM", reader.read(FUNCTION).authType());
        assertEquals("AWS_IAM", reader.read(FUNCTION).authType());

        verify(lambda, times(1)).getFunctionUrlConfig(any(GetFunctionUrlConfigRequest.class));
        assertEquals(List.of("eu-west-1"), regions);
    }

    @Test
    void anOpenUrlOnEitherTheFunctionOrItsAliasIsOpen() {
        urls(Map.of("lookup:live", "NONE"));
        assertEquals("NONE", reader.read(FUNCTION + ":live").authType());
        assertEquals("ABSENT", reader.read(FUNCTION + ":7").authType());
        assertEquals("lookup:live", AwsLambdaUrlReader.functionName(FUNCTION + ":live"));
    }

    @Test
    void anotherAccountsFunctionIsNeverReadAndNeverCalledAbsent() {
        AwsLambdaUrlReader.Result result = reader.read(FUNCTION.replace("111122223333", "999999999999"));
        assertNull(result.authType());
        assertNull(result.failure());
        assertFalse(result.attributes(FUNCTION).containsKey("functionUrlAuthType"));
        verifyNoInteractions(lambda);
    }

    @Test
    void aFailedReadIsReportedNotGuessed() {
        when(lambda.getFunctionUrlConfig(any(GetFunctionUrlConfigRequest.class)))
                .thenThrow(LambdaException.builder().statusCode(500).message("error").build());
        assertNull(reader.read(FUNCTION).authType());
        assertNotNull(reader.read(FUNCTION).failure());
    }

    private void urls(Map<String, String> authTypes) {
        when(lambda.getFunctionUrlConfig(any(GetFunctionUrlConfigRequest.class))).thenAnswer(call -> {
            GetFunctionUrlConfigRequest request = call.getArgument(0);
            String key = request.functionName() + (request.qualifier() == null ? "" : ":" + request.qualifier());
            if (!authTypes.containsKey(key)) throw ResourceNotFoundException.builder().message("no url").build();
            return GetFunctionUrlConfigResponse.builder().authType(authTypes.get(key)).build();
        });
    }
}
