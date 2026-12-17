package com.prototype.vulnwatch.ticketing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.jsonPath;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.JiraAuthType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.JiraTicketingConfigService;
import com.prototype.vulnwatch.service.JiraTicketingConfigService.JiraRuntimeConfig;
import java.util.Optional;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

/** Automation delivery to Jira: a send whose answer was lost is found by its correlation label, not raised twice. */
class JiraAutomationRecoveryTest {
    private static final String CORRELATION = "scout:tenant:finding";
    private static final String LABEL = JiraTicketingProvider.correlationLabel(CORRELATION);
    private static final String SEARCH = "https://acme.atlassian.net/rest/api/3/search/jql?jql=labels%20%3D%20%22" + LABEL + "%22&fields=status&maxResults=1";

    private final RestTemplate rest = new RestTemplate();
    private final JiraTicketingConfigService configs = mock(JiraTicketingConfigService.class);
    private final Tenant tenant = mock(Tenant.class);
    private MockRestServiceServer server;
    private JiraTicketingProvider provider;

    @BeforeEach
    void setUp() {
        server = MockRestServiceServer.bindTo(rest).build();
        provider = new JiraTicketingProvider(configs, new OutboundHttpClient(rest, OutboundHostPolicy.forTests("jira=acme.atlassian.net")),
                new OutboundPolicyFactory(new OutboundPolicyDefaults(0, 1, 0, 0, true, true)), new ObjectMapper());
        when(configs.resolveRuntimeConfig(tenant)).thenReturn(Optional.of(new JiraRuntimeConfig(
                "https://acme.atlassian.net", JiraAuthType.BASIC, "bot@acme.test", "token", "SEC", null, "Task", null, false, true)));
    }

    @Test
    void createsTheIssueWithItsCorrelationLabelWhenNoneExists() {
        server.expect(requestTo(SEARCH)).andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"issues\":[]}", MediaType.APPLICATION_JSON));
        server.expect(requestTo("https://acme.atlassian.net/rest/api/3/issue")).andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.fields.labels", Matchers.hasItem(LABEL)))
                .andRespond(withSuccess("{\"id\":\"7\",\"key\":\"SEC-7\"}", MediaType.APPLICATION_JSON));

        assertEquals("SEC-7", provider.createOrRecoverForFinding(tenant, finding(), TicketRequest.empty(), CORRELATION, false).externalKey());
        server.verify();
    }

    @Test
    void returnsTheEarlierIssueInsteadOfRaisingASecond() {
        server.expect(requestTo(SEARCH)).andRespond(withSuccess(
                "{\"issues\":[{\"id\":\"7\",\"key\":\"SEC-7\",\"fields\":{\"status\":{\"name\":\"In Progress\"}}}]}", MediaType.APPLICATION_JSON));

        TicketRef ref = provider.createOrRecoverForFinding(tenant, finding(), TicketRequest.empty(), CORRELATION, false);
        assertEquals("SEC-7", ref.externalKey());
        assertEquals("In Progress", ref.status());
        server.verify();
    }

    @Test
    void recoveryOnlyNeverCreates() {
        server.expect(requestTo(SEARCH)).andRespond(withSuccess("{\"issues\":[]}", MediaType.APPLICATION_JSON));
        assertEquals("JIRA_OUTCOME_UNCONFIRMED", assertThrows(IllegalStateException.class,
                () -> provider.createOrRecoverForFinding(tenant, finding(), TicketRequest.empty(), CORRELATION, true)).getMessage());
        server.verify();
    }

    @Test
    void dataCenterFallsBackToTheVersionTwoSearch() {
        server.expect(requestTo(SEARCH)).andRespond(withStatus(HttpStatus.NOT_FOUND));
        server.expect(requestTo(SEARCH.replace("/rest/api/3/search/jql", "/rest/api/2/search")))
                .andRespond(withSuccess("{\"issues\":[{\"id\":\"9\",\"key\":\"SEC-9\"}]}", MediaType.APPLICATION_JSON));
        assertEquals("SEC-9", provider.createOrRecoverForFinding(tenant, finding(), TicketRequest.empty(), CORRELATION, true).externalKey());
        server.verify();
    }

    private static Finding finding() {
        Finding finding = mock(Finding.class);
        when(finding.getDisplayId()).thenReturn("F-1");
        when(finding.getTitle()).thenReturn("Vulnerable package");
        return finding;
    }
}
