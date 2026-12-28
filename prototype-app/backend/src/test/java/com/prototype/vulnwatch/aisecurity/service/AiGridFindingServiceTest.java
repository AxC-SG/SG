package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.service.FindingCreationService;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.service.FindingListProjectionService;
import com.prototype.vulnwatch.service.FindingRiskService;
import com.prototype.vulnwatch.service.FindingWorkflowService;
import com.prototype.vulnwatch.service.RiskPolicyService;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

class AiGridFindingServiceTest {
    private final NamedParameterJdbcTemplate jdbc = mock(NamedParameterJdbcTemplate.class);
    private final FindingRepository findings = mock(FindingRepository.class);
    private final FindingWorkflowService workflow = mock(FindingWorkflowService.class);
    private final FindingListProjectionService projections = mock(FindingListProjectionService.class);
    private final AiGridFindingService service = new AiGridFindingService(jdbc, new ObjectMapper(), findings,
            mock(RiskPolicyService.class), mock(FindingRiskService.class), workflow, projections);
    private final Tenant tenant = mock(Tenant.class);

    private final FindingCreationService creation=mock(FindingCreationService.class);
    @BeforeEach void configureCreation(){org.springframework.test.util.ReflectionTestUtils.setField(service,"creation",creation);when(tenant.getId()).thenReturn(UUID.randomUUID());}

    @Test
    void aPolicyThatIsOffNeverTouchesFindings() {
        service.reconcile(tenant, result("DISABLED", "FAIL"));
        service.reconcile(tenant, result("DISABLED", "PASS"));

        verifyNoInteractions(jdbc, creation, workflow, findings);
    }

    @Test
    void projectionRefreshIsExplicitlyBatchedOutsideIndividualFindingReconciliation() {
        service.reconcile(tenant, result("DISABLED", "FAIL"));
        verifyNoInteractions(projections);

        service.refreshProjectionAfterCommit(tenant);

        verify(projections).refreshTenant(tenant);
    }

    private AiGridFindingService.AssessmentResult result(String selection, String decision) {
        return new AiGridFindingService.AssessmentResult(UUID.randomUUID(), UUID.randomUUID(),
                "POLICY", "1.0.0", "Policy",
                "HIGH", selection, decision, "REASON", UUID.randomUUID(), "fingerprint", Map.of());
    }
}
