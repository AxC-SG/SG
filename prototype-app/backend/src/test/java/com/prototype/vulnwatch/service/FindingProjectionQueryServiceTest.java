package com.prototype.vulnwatch.service;

import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Tenant;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

@ExtendWith(MockitoExtension.class)
class FindingProjectionQueryServiceTest {

    @Mock
    private NamedParameterJdbcTemplate jdbcTemplate;

    @Mock
    private TenantSchemaExecutionService tenantSchemaExecutionService;

    @Mock
    private FindingProjectionStatusService findingProjectionStatusService;

    @Mock
    private FindingProjectionRefreshService findingProjectionRefreshService;

    @Mock
    private PlatformTransactionManager transactionManager;

    private FindingProjectionQueryService service;

    @BeforeEach
    void setUp() {
        service = new FindingProjectionQueryService(
                jdbcTemplate,
                tenantSchemaExecutionService,
                findingProjectionStatusService,
                findingProjectionRefreshService,
                transactionManager
        );
    }

    @Test
    void ensureTenantProjectionRefreshesWhenProjectionIsStale() {
        Tenant tenant = tenant("stale");
        when(findingProjectionStatusService.inspectProjectionStatus(tenant))
                .thenReturn(new FindingListProjectionService.ProjectionStatus(
                        Instant.now().minusSeconds(3600),
                        12,
                        12,
                        40L,
                        true,
                        0L
                ));

        service.ensureTenantProjection(tenant);

        verify(findingProjectionRefreshService).refreshTenant(tenant);
    }

    @Test
    void ensureTenantProjectionSkipsRefreshWhenProjectionIsFresh() {
        Tenant tenant = tenant("fresh");
        when(findingProjectionStatusService.inspectProjectionStatus(tenant))
                .thenReturn(new FindingListProjectionService.ProjectionStatus(
                        Instant.now(),
                        12,
                        12,
                        40L,
                        false,
                        0L
                ));

        service.ensureTenantProjection(tenant);

        verify(findingProjectionRefreshService, never()).refreshTenant(tenant);
    }

    @Test
    void cursorDecoderRetainsMicrosecondsAndAcceptsLegacyMilliseconds() {
        var due = Instant.parse("2027-01-23T10:54:30.014335Z");
        var updated = Instant.parse("2026-12-24T16:33:10.733837Z");
        var id = UUID.randomUUID();
        for (boolean legacy : java.util.List.of(false, true)) {
            String payload = "5.0|" + (legacy ? due.toEpochMilli() : due) + "|" + (legacy ? updated.toEpochMilli() : updated) + "|" + id;
            String cursor = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            Object state = org.springframework.test.util.ReflectionTestUtils.invokeMethod(service, "decodeCursor", cursor);
            org.junit.jupiter.api.Assertions.assertEquals(legacy ? Instant.ofEpochMilli(due.toEpochMilli()) : due,
                    org.springframework.test.util.ReflectionTestUtils.getField(state, "dueAt"));
            org.junit.jupiter.api.Assertions.assertEquals(legacy ? Instant.ofEpochMilli(updated.toEpochMilli()) : updated,
                    org.springframework.test.util.ReflectionTestUtils.getField(state, "updatedAt"));
        }
    }

    private Tenant tenant(String name) {
        Tenant tenant = new Tenant();
        tenant.setId(UUID.randomUUID());
        tenant.setName(name);
        tenant.setSchemaName("tenant_" + name);
        return tenant;
    }
}
