package com.prototype.vulnwatch.client.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class AdvisoryFetchServiceTest {

    @Test
    void removeElementsDropsStyleAndScriptBlocksCaseInsensitively() {
        String html = "before<STYLE type=\"x\">p{}</style>middle<script>alert(1)</SCRIPT>after";

        String text = AdvisoryFetchService.removeElements(AdvisoryFetchService.removeElements(html, "style"), "script");

        assertThat(text).isEqualTo("before middle after");
    }

    @Test
    void removeElementsDropsTheRestOfThePageAfterAnUnclosedElement() {
        assertThat(AdvisoryFetchService.removeElements("keep<script>never closed", "script")).isEqualTo("keep ");
    }

    @Test
    void removeElementsIsLinearOnRepeatedUnclosedTags() {
        String hostile = "<style>".repeat(200_000) + "<script>".repeat(200_000);

        String text = assertTimeoutPreemptively(Duration.ofSeconds(2), () ->
                AdvisoryFetchService.removeElements(AdvisoryFetchService.removeElements(hostile, "style"), "script"));

        assertThat(text).isEqualTo(" ");
    }

    @Test
    void fetchAdvisoryContentReturnsVisibleTextOnly() {
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer server = MockRestServiceServer.createServer(restTemplate);
        server.expect(requestTo("https://vendor.example/advisory"))
                .andRespond(withSuccess(
                        "<html><style>.x{}</style><script>var a=1;</script><p>Upgrade to version 2.4.1 to fix the flaw</p></html>",
                        MediaType.TEXT_HTML));

        String content = new AdvisoryFetchService(restTemplate).fetchAdvisoryContent(List.of("https://vendor.example/advisory"));

        assertThat(content).contains("Upgrade to version 2.4.1 to fix the flaw").doesNotContain("var a").doesNotContain(".x{}");
        server.verify();
    }
}
