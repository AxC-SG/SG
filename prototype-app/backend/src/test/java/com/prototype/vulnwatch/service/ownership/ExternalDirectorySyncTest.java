package com.prototype.vulnwatch.service.ownership;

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
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderSync;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The Entra/Okta worker: off by default, one switch per kind, and a run always selects its tenant explicitly. */
class ExternalDirectorySyncTest {

    private final TenantService tenants = mock(TenantService.class);
    private final DirectoryProviderSync engine = mock(DirectoryProviderSync.class);
    private final BackgroundTaskExecutionPolicy policy = mock(BackgroundTaskExecutionPolicy.class);
    private final DirectoryProviderClient entra = mock(DirectoryProviderClient.class);
    private final DirectoryProviderClient okta = mock(DirectoryProviderClient.class);
    private final DirectoryProviderClient serviceNow = mock(DirectoryProviderClient.class);
    private final Tenant tenant = mock(Tenant.class);

    @BeforeEach
    void setUp() {
        when(entra.kind()).thenReturn("ENTRA");
        when(okta.kind()).thenReturn("OKTA");
        when(serviceNow.kind()).thenReturn("SERVICENOW");
        when(tenant.getId()).thenReturn(UUID.randomUUID());
        when(tenants.listActiveTenants()).thenReturn(List.of(tenant));
        when(policy.allowsBackgroundTask(any())).thenReturn(true);
    }

    private ExternalDirectorySync sync(boolean entraOn, boolean oktaOn) {
        return new ExternalDirectorySync(tenants, engine, List.of(serviceNow, entra, okta), policy, entraOn, oktaOn, Duration.ofHours(4));
    }

    @Test
    void doesNothingWhileBothSwitchesAreOff() {
        sync(false, false).runScheduled();
        verifyNoInteractions(engine);
        verify(tenants, never()).listActiveTenants();
    }

    @Test
    void runsOnlyTheKindsThatAreSwitchedOnAndNeverServiceNow() {
        sync(true, false).runScheduled();
        verify(engine).runForTenant(eq(tenant), eq(entra), eq(true), any());
        verify(engine, never()).runForTenant(any(), eq(okta), anyBoolean(), any());
        verify(engine, never()).runForTenant(any(), eq(serviceNow), anyBoolean(), any());
    }

    @Test
    void doesNothingWhenBackgroundTasksAreNotAllowed() {
        when(policy.allowsBackgroundTask(any())).thenReturn(false);
        sync(true, true).runScheduled();
        verifyNoInteractions(engine);
    }

    @Test
    void oneTenantFailingDoesNotStopTheNext() {
        Tenant other = mock(Tenant.class);
        when(other.getId()).thenReturn(UUID.randomUUID());
        when(tenants.listActiveTenants()).thenReturn(List.of(tenant, other));
        when(engine.runForTenant(eq(tenant), any(), anyBoolean(), any())).thenThrow(new IllegalStateException("boom"));
        sync(true, false).runScheduled();
        verify(engine).runForTenant(eq(other), eq(entra), eq(true), any());
    }

    @Test
    void aManualRunOfASwitchedOffKindIsHandedToTheEngineAsDisabled() {
        UUID source = UUID.randomUUID();
        sync(false, true).runSource(tenant, source, "ENTRA");
        verify(engine).runSource(eq(tenant), eq(source), eq(entra), eq(false), any());
        sync(false, true).runSource(tenant, source, "SERVICENOW");
        verify(engine, never()).runSource(any(), any(), eq(serviceNow), anyBoolean(), any());
    }
}
