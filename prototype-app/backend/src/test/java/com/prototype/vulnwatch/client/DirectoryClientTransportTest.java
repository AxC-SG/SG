package com.prototype.vulnwatch.client;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.CheckedOutboundRequestFactory;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import com.prototype.vulnwatch.config.HttpClientConfig;
import org.junit.jupiter.api.Test;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.RestTemplate;

/**
 * A mock server cannot prove that redirects are off or that TLS is verified. These assertions pin what can be proven: every
 * directory client is built on the {@code OutboundHttpClient} that the application configures, whose transport is the
 * {@link CheckedOutboundRequestFactory} (redirect handling disabled, hosts checked, pinned DNS) and not a trust-all or
 * redirect-following factory.
 */
class DirectoryClientTransportTest {

    private final HttpClientConfig config = new HttpClientConfig();
    private final OutboundHostPolicy policy = OutboundHostPolicy.forTests();
    private final CheckedOutboundRequestFactory factory = config.checkedOutboundRequestFactory(policy, 1_000, 1_000);
    private final OutboundHttpClient http = config.outboundHttpClient(
            config.restTemplate(new RestTemplateBuilder(), policy, factory, 1_000, 1_000, 1_024, 1_000), policy);
    private final OutboundPolicyFactory policies = new OutboundPolicyFactory(new OutboundPolicyDefaults(0, 3, 0, 500, true, true));

    /** The request factory beneath the template's interceptors. */
    private static Object transportOf(OutboundHttpClient client) {
        RestTemplate template = (RestTemplate) ReflectionTestUtils.getField(client, "restTemplate");
        Object factory = template.getRequestFactory();
        Object inner = ReflectionTestUtils.getField(factory, "requestFactory");
        return inner == null ? factory : inner;
    }

    @Test
    void theConfiguredTransportIsTheCheckedFactory() {
        assertThat(transportOf(http)).isSameAs(factory).isInstanceOf(CheckedOutboundRequestFactory.class);
    }

    @Test
    void theEntraClientIsBuiltOnTheCheckedTransport() {
        EntraDirectoryClient client = new EntraDirectoryClient(http, policies, new ObjectMapper());
        assertThat(transportOf((OutboundHttpClient) ReflectionTestUtils.getField(client, "http"))).isInstanceOf(CheckedOutboundRequestFactory.class);
    }

    @Test
    void theOktaClientIsBuiltOnTheCheckedTransport() {
        OktaDirectoryClient client = new OktaDirectoryClient(http, policies, policy, new ObjectMapper());
        assertThat(transportOf((OutboundHttpClient) ReflectionTestUtils.getField(client, "http"))).isInstanceOf(CheckedOutboundRequestFactory.class);
    }
}
