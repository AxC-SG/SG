package com.prototype.vulnwatch.service.ownership.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantService;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The single directory worker: every kind behind its own default-off switch, one tenant selected explicitly per run. */
class DirectorySyncSchedulerTest {

    private final TenantService tenants = mock(TenantService.class);
    private final DirectoryProviderSync engine = mock(DirectoryProviderSync.class);
    private final BackgroundTaskExecutionPolicy policy = mock(BackgroundTaskExecutionPolicy.class);
    private final DirectoryProviderClient entra = mock(DirectoryProviderClient.class);
    private final DirectoryProviderClient okta = mock(DirectoryProviderClient.class);
    private final DirectoryProviderClient serviceNow = mock(DirectoryProviderClient.class);
    private final DirectorySyncMetrics metrics = mock(DirectorySyncMetrics.class);
    private final Tenant tenant = mock(Tenant.class);

    @BeforeEach
    void setUp() {
        when(entra.kind()).thenReturn("ENTRA");
        when(okta.kind()).thenReturn("OKTA");
        when(serviceNow.kind()).thenReturn("SERVICENOW");
        when(tenant.getId()).thenReturn(UUID.randomUUID());
        when(tenants.listActiveTenants()).thenReturn(List.of(tenant));
        when(policy.allowsBackgroundTask(any())).thenReturn(true);
        when(engine.cursorAgesSeconds(any())).thenReturn(Map.of("ENTRA", new DirectoryProviderSync.CursorAge(90, 0), "OKTA", new DirectoryProviderSync.CursorAge(5, 0)));
    }

    private DirectorySyncScheduler scheduler(boolean serviceNowOn, boolean entraOn, boolean oktaOn) {
        return new DirectorySyncScheduler(tenants, engine, List.of(okta, entra, serviceNow), policy, metrics, serviceNowOn, entraOn, oktaOn,
                Duration.ofHours(3), Duration.ofHours(4));
    }

    @Test
    void doesNothingWhileEveryKindIsOff() {
        scheduler(false, false, false).runScheduled();
        verifyNoInteractions(engine);
        verify(tenants, never()).listActiveTenants();
    }

    @Test
    void runsOnlyTheKindsThatAreSwitchedOnEachOncePerTenant() {
        scheduler(true, true, false).runScheduled();
        verify(engine).runForTenant(tenant, serviceNow, true, Duration.ofHours(3));
        verify(engine).runForTenant(tenant, entra, true, Duration.ofHours(4));
        verify(engine, never()).runForTenant(any(), eq(okta), anyBoolean(), any());
    }

    @Test
    void recordsTheCursorAgeOnlyOfKindsThatAreOn() {
        scheduler(false, true, false).runScheduled();
        verify(metrics).recordCursorAge(tenant.getId(), "ENTRA", 90L, 0L);
        verify(metrics, never()).recordCursorAge(any(), eq("OKTA"), org.mockito.ArgumentMatchers.anyLong(), org.mockito.ArgumentMatchers.anyLong());
    }

    @Test
    void doesNothingWhenBackgroundTasksAreNotAllowed() {
        when(policy.allowsBackgroundTask(any())).thenReturn(false);
        scheduler(true, true, true).runScheduled();
        verifyNoInteractions(engine);
    }

    @Test
    void oneTenantFailingDoesNotStopTheNext() {
        Tenant other = mock(Tenant.class);
        when(other.getId()).thenReturn(UUID.randomUUID());
        when(tenants.listActiveTenants()).thenReturn(List.of(tenant, other));
        when(engine.runForTenant(eq(tenant), any(), anyBoolean(), any())).thenThrow(new IllegalStateException("boom"));
        scheduler(false, true, false).runScheduled();
        verify(engine).runForTenant(eq(other), eq(entra), eq(true), any());
    }

    @Test
    void aManualRunOfASwitchedOffKindIsHandedToTheEngineAsDisabled() {
        UUID source = UUID.randomUUID();
        scheduler(false, false, true).runSource(tenant, source, "ENTRA");
        verify(engine).runSource(eq(tenant), eq(source), eq(entra), eq(false), any());
        assertThat(scheduler(true, true, true).runSource(tenant, source, "NOPE")).isEmpty();
    }

    @Test
    void aRunWithoutATenantFailsClosedBeforeAnythingIsRead() {
        assertThatThrownBy(() -> scheduler(true, true, true).runForTenant(null)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> scheduler(true, true, true).runSource(null, UUID.randomUUID(), "ENTRA")).isInstanceOf(IllegalStateException.class);
        verifyNoInteractions(engine);
    }
}
