package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.support.CallbackPreferringPlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

/** The manual recompute trigger queues every open finding; the queue worker applies the configuration. */
@ExtendWith(MockitoExtension.class)
class FindingsScoreRecomputeServiceTest {

    @Mock private FindingRepository findingRepository;
    @Mock private RiskPolicyService riskPolicyService;
    @Mock private FindingRiskRescoreService rescorer;
    @Mock private TenantSchemaExecutionService tenantSchemaExecutionService;
    @Mock private CallbackPreferringPlatformTransactionManager transactionManager;

    private FindingsScoreRecomputeService service;

    @BeforeEach
    void setUp() {
        service = new FindingsScoreRecomputeService(
                findingRepository,
                riskPolicyService,
                TestFindingRisk.create(),
                rescorer,
                tenantSchemaExecutionService,
                transactionManager
        );
        doAnswer(invocation -> invocation.getArgument(1, java.util.function.Supplier.class).get())
                .when(tenantSchemaExecutionService)
                .run(org.mockito.ArgumentMatchers.nullable(Tenant.class), org.mockito.ArgumentMatchers.<java.util.function.Supplier<Object>>any());
        doAnswer(invocation -> invocation.getArgument(1, org.springframework.transaction.support.TransactionCallback.class)
                .doInTransaction(new SimpleTransactionStatus()))
                .when(transactionManager)
                .execute(any(org.springframework.transaction.TransactionDefinition.class), any(org.springframework.transaction.support.TransactionCallback.class));
    }

    @Test
    void recomputeAllQueuesEveryOpenFindingInTheTenantSchema() {
        Tenant tenant = new Tenant();
        tenant.setId(UUID.randomUUID());
        tenant.setName("workspace");
        when(rescorer.enqueueAllOpen("manual-recompute")).thenReturn(42);

        assertEquals(42, service.recomputeAll(tenant));
        verify(rescorer).enqueueAllOpen("manual-recompute");
        verify(tenantSchemaExecutionService).run(org.mockito.ArgumentMatchers.eq(tenant),
                org.mockito.ArgumentMatchers.<java.util.function.Supplier<Object>>any());
    }
}
