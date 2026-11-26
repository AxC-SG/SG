package com.prototype.vulnwatch.ticketing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * CVE-level ticketing (Phase 0B §4.9): the CVE's findings are routed by owner, one ticket per batch, in the tenant's
 * active ticketing system; the caller's per-asset group is ignored.
 */
class TicketingServiceCveTest {

    private final FindingRepository findings = mock(FindingRepository.class);
    private final Tenant tenant = mock(Tenant.class);

    @Test
    void raisesOneTicketPerBatchToTheRoutedGroupIgnoringTheCallersGroup() {
        TicketingProvider provider = provider(TicketingSystem.SERVICENOW);
        TicketingService service = serviceWith(provider);
        UUID componentId = UUID.randomUUID();
        openFinding(componentId);

        List<TicketRef> refs = service.createTicketsForCve(tenant, "CVE-2026-1", request(
                asset(componentId.toString(), "web-01", "openssl", "Platform Team")), TicketingServices.context());

        assertEquals(1, refs.size());
        ArgumentCaptor<CveTicketRequest> captor = ArgumentCaptor.forClass(CveTicketRequest.class);
        verify(provider).createForCve(eq(tenant), captor.capture());
        assertEquals(TicketingServices.DEFAULT_GROUP, captor.getValue().assignmentGroup());
        assertTrue(captor.getValue().safeAssets().stream().allMatch(a -> a.assignmentGroup() == null));
    }

    /**
     * The whole point of routing this path through the framework: a tenant with Jira enabled
     * must get Jira issues for CVEs too, not ServiceNow incidents.
     */
    @Test
    void routesCveTicketsToJiraWhenJiraIsActive() {
        TicketingProvider serviceNow = provider(TicketingSystem.SERVICENOW);
        TicketingProvider jira = provider(TicketingSystem.JIRA);
        TicketingService service = TicketingServices.routed(
                new TicketingProviderRegistry(List.of(serviceNow, jira)), findings);
        UUID componentId = UUID.randomUUID();
        openFinding(componentId);

        List<TicketRef> refs = service.createTicketsForCve(tenant, "CVE-2026-1", request(
                asset(componentId.toString(), "web-01", "openssl", null)), TicketingServices.context());

        assertEquals(TicketingSystem.JIRA, refs.get(0).system());
        verify(serviceNow, never()).createForCve(any(), any());
    }

    @Test
    void linksMatchingFindingsWithTheProviderThatRaisedTheTicket() {
        TicketingProvider provider = provider(TicketingSystem.JIRA);
        TicketingService service = TicketingServices.routed(
                new TicketingProviderRegistry(List.of(provider)), findings);
        UUID componentId = UUID.randomUUID();
        Finding finding = openFinding(componentId);

        service.createTicketsForCve(tenant, "CVE-2026-1", request(
                asset(componentId.toString(), "web-01", "openssl", null)), TicketingServices.context());

        verify(finding).setIncidentId("TICKET-1");
        verify(finding).setIncidentProvider("jira");
        // Seeding the watermark stops the next sync pushing a redundant update for a ticket
        // that was just created from this very status.
        verify(finding).setIncidentPushedStatus("OPEN");
        verify(findings).saveAll(anyList());
    }

    /** A malformed component id matches no finding, so nothing can be routed and no ticket is raised. */
    @Test
    void anUnparseableComponentIdRoutesNothing() {
        TicketingProvider provider = provider(TicketingSystem.SERVICENOW);
        TicketingService service = serviceWith(provider);

        assertThrows(TicketRoutingService.RoutingChangedException.class, () -> service.createTicketsForCve(tenant, "CVE-2026-1",
                request(asset("not-a-uuid", "web-01", "openssl", null)), TicketingServices.context()));

        verify(findings, never()).findByComponentIdInAndVulnerabilityCveId(anyList(), anyString());
        verify(provider, never()).createForCve(any(), any());
    }

    @Test
    void refusesWhenNoTicketingSystemIsConfigured() {
        TicketingProvider provider = mock(TicketingProvider.class);
        when(provider.system()).thenReturn(TicketingSystem.SERVICENOW);
        when(provider.isConfigured(tenant)).thenReturn(false);
        TicketingService service = TicketingServices.routed(
                new TicketingProviderRegistry(List.of(provider)), findings);

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.createTicketsForCve(tenant, "CVE-2026-1", request(), TicketingServices.context()));

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, ex.getStatusCode());
    }

    private Finding openFinding(UUID componentId) {
        Finding finding = mock(Finding.class);
        UUID id = UUID.randomUUID();
        when(finding.getId()).thenReturn(id);
        when(finding.getStatus()).thenReturn(FindingStatus.OPEN);
        when(findings.findByComponentIdInAndVulnerabilityCveId(List.of(componentId), "CVE-2026-1")).thenReturn(List.of(finding));
        when(findings.findAllById(List.of(id))).thenReturn(List.of(finding));
        return finding;
    }

    private TicketingService serviceWith(TicketingProvider provider) {
        return TicketingServices.routed(new TicketingProviderRegistry(List.of(provider)), findings);
    }

    private TicketingProvider provider(TicketingSystem system) {
        TicketingProvider provider = mock(TicketingProvider.class);
        when(provider.system()).thenReturn(system);
        when(provider.isConfigured(tenant)).thenReturn(true);
        when(provider.createForCve(eq(tenant), any(CveTicketRequest.class))).thenReturn(
                new TicketRef(system, "TICKET-1", "1", "https://example.test/TICKET-1", "New", "created"));
        return provider;
    }

    private static CveTicketRequest request(TicketAsset... assets) {
        return new CveTicketRequest("CVE-2026-1", null, "HIGH", "HIGH", null, null, null, null,
                List.of(assets));
    }

    private static TicketAsset asset(String componentId, String name, String pkg, String group) {
        return new TicketAsset(componentId, name, "sys-" + name, "HOST", pkg, "1.0", group);
    }
}
