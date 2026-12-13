package com.prototype.vulnwatch.aisecurity.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Asset dedup §17.2 A0: Azure resource IDs are case-insensitive; other providers' IDs are not. */
class AiSecurityResourceIdCaseTest {

    @Test
    void azureIdsAreStoredLowercase() {
        assertThat(AiSecurityObservationService.storedResourceId("AZURE",
                "/subscriptions/ABC/resourceGroups/RG/providers/Microsoft.CognitiveServices/accounts/Foundry"))
                .isEqualTo("/subscriptions/abc/resourcegroups/rg/providers/microsoft.cognitiveservices/accounts/foundry");
    }

    @Test
    void otherProvidersKeepTheirCase() {
        String arn = "arn:aws:bedrock:us-east-1:123456789012:agent/ABCDEFGHIJ";
        assertThat(AiSecurityObservationService.storedResourceId("AWS", arn)).isEqualTo(arn);
        assertThat(AiSecurityObservationService.storedResourceId("AZURE", null)).isNull();
    }
}
