package com.prototype.vulnwatch.ticketing;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.repo.FindingRepository;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionStatus;

/**
 * Unit-test wiring for {@link TicketingService}: routing is mocked to send every requested finding as one Unowned batch
 * to the tenant default group (Phase 0B §4.9), and the routing-hash check passes.
 */
final class TicketingServices {

    static final String DEFAULT_GROUP = "Service Desk";

    private TicketingServices() { }

    static TicketingService routed(TicketingProviderRegistry registry, FindingRepository findings) {
        TicketingService service = new TicketingService(registry, findings);
        TicketRoutingService routing = mock(TicketRoutingService.class);
        when(routing.plan(any(), any(), any())).thenAnswer(call -> {
            List<UUID> ids = call.getArgument(1);
            Map<UUID, TicketRoutingService.Target> targets = new LinkedHashMap<>();
            ids.forEach(id -> targets.put(id, new TicketRoutingService.Target(id, null, null, "UNOWNED", null, null, null, null)));
            List<TicketRoutingService.Batch> batches = ids.isEmpty() ? List.of()
                    : List.of(new TicketRoutingService.Batch("UNOWNED", null, null, DEFAULT_GROUP, RoutingSource.TENANT_DEFAULT, List.copyOf(ids)));
            return new TicketRoutingService.Plan(new TicketRoutingService.Preview(batches, List.of(), List.of(), DEFAULT_GROUP, "hash", null), targets);
        });
        PlatformTransactionManager transactions = mock(PlatformTransactionManager.class);
        when(transactions.getTransaction(any())).thenReturn(mock(TransactionStatus.class));
        service.configure(routing, mock(JdbcTemplate.class), transactions);
        return service;
    }

    static TicketingService.TicketContext context() {
        return new TicketingService.TicketContext("analyst", "DEFAULT", "hash", TicketRoutingService.Choice.none());
    }
}
