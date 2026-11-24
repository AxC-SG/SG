package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Tenant;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.server.ResponseStatusException;

class GovernedExportServiceTest {

    private AuditEventService audit;
    private TenantQuotaService quota;
    private RequestActorService actors;
    private GovernedExportService service;
    private Tenant tenant;

    @BeforeEach
    void setUp() {
        audit = mock(AuditEventService.class);
        quota = mock(TenantQuotaService.class);
        actors = mock(RequestActorService.class);
        tenant = new Tenant();
        tenant.setSlug("acme");
        when(actors.currentActor()).thenReturn(new RequestActor("analyst-1", false, UUID.randomUUID(), "Acme", Set.of("SECURITY_ANALYST")));
        service = new GovernedExportService(audit, quota, actors);
    }

    private GovernedExportService.Spec spec(boolean pii, String reason, Set<String> roles) {
        return new GovernedExportService.Spec(tenant, "test.exported", "cve", "CVE-1", roles, 3, pii, reason, Map.of("cveId", "CVE-1"));
    }

    @Test
    void watermarkLinePresent() {
        String out = service.export(spec(false, "board review", Set.of("SECURITY_ANALYST")), "body line");
        String first = out.lines().findFirst().orElseThrow();
        assertThat(first).matches("Exported by analyst-1 at \\S+ for tenant acme; reason: board review");
        assertThat(out).endsWith("\nbody line");
    }

    @Test
    void watermarkStaysOnOneLineWhateverTheReasonHolds() {
        String line = GovernedExportService.watermark("a\nb", Instant.EPOCH, "t\r\n", "x\ny=cmd");
        assertThat(line).doesNotContain("\n").doesNotContain("\r");
        assertThat(line).startsWith("Exported by a b at 1970-01-01T00:00:00Z for tenant t; reason: x y=cmd");
    }

    @Test
    void piiExportRequiresReason() {
        assertThatThrownBy(() -> service.export(spec(true, "  ", Set.of("SECURITY_ANALYST")), "x"))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("REASON_REQUIRED");
        verify(audit, never()).record(anyString(), anyString(), anyString(), any());
        assertThat(service.export(spec(true, "audit request", Set.of("SECURITY_ANALYST")), "x")).contains("reason: audit request");
    }

    @Test
    void nonPiiExportWithoutReasonStillWorks() {
        assertThat(service.export(spec(false, null, Set.of("SECURITY_ANALYST")), "x")).startsWith("Exported by").contains("reason: none");
    }

    @Test
    void roleOutsideTheExportSetIsDeniedBeforeAnyAudit() {
        assertThatThrownBy(() -> service.export(spec(false, null, Set.of("TENANT_ADMIN")), "x")).isInstanceOf(AccessDeniedException.class);
        verify(audit, never()).record(anyString(), anyString(), anyString(), any());
    }

    @Test
    void quotaIsCheckedForTheRowCount() {
        doThrow(new QuotaExceededException("TENANT_EXPORT_ROW_LIMIT_EXCEEDED", "limit")).when(quota).assertCanExportRows(tenant, 3L);
        assertThatThrownBy(() -> service.export(spec(false, null, Set.of("SECURITY_ANALYST")), "x")).isInstanceOf(QuotaExceededException.class);
        verify(audit, never()).record(anyString(), anyString(), anyString(), any());
    }

    @Test
    void auditHoldsReferencesAndCountsNotTheReason() {
        service.export(spec(true, "secret-reason-text", Set.of("SECURITY_ANALYST")), "x");
        ArgumentCaptor<String> details = ArgumentCaptor.forClass(String.class);
        verify(audit).record(eq("test.exported"), eq("cve"), eq("CVE-1"), details.capture());
        assertThat(details.getValue()).contains("\"cveId\":\"CVE-1\"").contains("\"rowCount\":3").contains("\"piiColumns\":true")
                .contains("\"reasonProvided\":true").doesNotContain("secret-reason-text").doesNotContain("analyst-1");
    }

    @Test
    void formulaValuesAreEscapedAndLineBreaksFlattened() {
        assertThat(GovernedExportService.escapeCell("=SUM(A1)")).isEqualTo("'=SUM(A1)");
        assertThat(GovernedExportService.escapeCell("+1")).isEqualTo("'+1");
        assertThat(GovernedExportService.escapeCell("-1")).isEqualTo("'-1");
        assertThat(GovernedExportService.escapeCell("@x")).isEqualTo("'@x");
        assertThat(GovernedExportService.escapeCell("a\n=b")).isEqualTo("a =b");
        assertThat(GovernedExportService.escapeCell("plain")).isEqualTo("plain");
    }
}
