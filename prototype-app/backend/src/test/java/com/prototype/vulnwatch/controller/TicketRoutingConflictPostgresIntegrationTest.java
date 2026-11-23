package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.asPlatformOwner;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.ticketing.TicketRoutingService;
import com.prototype.vulnwatch.ticketing.TicketingService;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** A refused create (routing changed, stale hash) reaches the client as 409 TICKET_ROUTING_CHANGED carrying the fresh preview. */
@PostgresControllerIntegrationTest
class TicketRoutingConflictPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("ticket_routing_409");

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mockMvc;
    @MockitoBean private TicketingService ticketing;

    @Test
    void routingChangedOnCveCreateIs409WithTheFreshPreview() throws Exception {
        var fresh = new TicketRoutingService.Preview(true, List.of(), List.of(), List.of(), null, "fresh-hash", Instant.now());
        when(ticketing.createTicketsForCve(any(), anyString(), any(), any()))
                .thenThrow(new TicketRoutingService.RoutingChangedException("Ticket routing changed", fresh));
        mockMvc.perform(asPlatformOwner(authedPost("/api/cve-detail/CVE-2026-0001/ticket")).contentType("application/json")
                        .content("{\"severity\":\"HIGH\",\"affectedAssets\":[]}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("TICKET_ROUTING_CHANGED"))
                .andExpect(jsonPath("$.preview.routingHash").value("fresh-hash"));
    }
}
