package com.prototype.vulnwatch.aisecurity.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService.OwnershipEnvelope;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.AiArtifactOwnership;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Summary;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

class AiOwnershipReadServiceTest {

    private final OwnershipReadAdapter adapter = mock(OwnershipReadAdapter.class);
    private final MeterRegistry registry = new SimpleMeterRegistry();
    @SuppressWarnings("unchecked")
    private final ObjectProvider<MeterRegistry> provider = mock(ObjectProvider.class);
    private final UUID tenant = UUID.randomUUID();

    @AfterEach
    void clear() { TenantContext.clear(); }

    private AiOwnershipReadService service() {
        when(provider.getIfAvailable()).thenReturn(registry);
        TenantContext.setCurrentTenantId(tenant);
        return new AiOwnershipReadService(adapter, provider);
    }

    private static AiArtifactOwnership canonical(UUID id, String team, String legacy) {
        return new AiArtifactOwnership(new Summary(id, "AI_GRID", "CANONICAL", UUID.randomUUID(), UUID.randomUUID(), team,
                team == null ? "UNOWNED" : "OWNED", null, null, "MANUAL", null, null, 0, null), legacy);
    }

    @Test
    void mismatchCounterIncrements() {
        UUID same = UUID.randomUUID(), different = UUID.randomUUID(), noLegacy = UUID.randomUUID(), unowned = UUID.randomUUID();
        when(adapter.forAiArtifacts(anyList())).thenReturn(Map.of(
                same, canonical(same, "Payments", " payments "),
                different, canonical(different, "Payments", "Legacy Co"),
                noLegacy, canonical(noLegacy, "Payments", null),
                unowned, canonical(unowned, null, "Legacy Co")));
        service().envelopes(List.of(same, different, noLegacy, unowned));
        assertThat(registry.counter(AiOwnershipReadService.MISMATCH_METRIC, "tenant", tenant.toString()).count())
                .as("different label and unowned-with-legacy-label count; same and missing legacy do not").isEqualTo(2.0);
    }

    @Test
    void legacyRowsNeverCountAsMismatch() {
        UUID id = UUID.randomUUID();
        when(adapter.forAiArtifacts(anyList())).thenReturn(Map.of(id, new AiArtifactOwnership(
                new Summary(id, "AI_GRID", "LEGACY_PENDING_MIGRATION", null, null, null, null, null, null, null, null, null, null, "Legacy Co"),
                "Legacy Co")));
        Map<UUID, OwnershipEnvelope> out = service().envelopes(List.of(id));
        assertThat(out.get(id).authorityState()).isEqualTo("LEGACY_PENDING_MIGRATION");
        assertThat(registry.find(AiOwnershipReadService.MISMATCH_METRIC).counters()).isEmpty();
    }

    @Test
    void unlinkedDeclaredResourceShowsReason() {
        when(adapter.aiCanonical()).thenReturn(true);
        OwnershipEnvelope envelope = service().forDeclaredResource(null);
        assertThat(envelope.ownershipStatus()).isEqualTo("UNOWNED");
        assertThat(envelope.ownerTeam()).isNull();
        assertThat(envelope.reason()).isEqualTo("not linked to an AI artifact");
    }

    @Test
    void declaredResourceShowsLinkedArtifactOwner() {
        UUID artifact = UUID.randomUUID();
        when(adapter.aiCanonical()).thenReturn(true);
        when(adapter.forAiArtifacts(anyList())).thenReturn(Map.of(artifact, canonical(artifact, "Payments", null)));
        OwnershipEnvelope envelope = service().forDeclaredResource(artifact);
        assertThat(envelope.ownerTeam()).isEqualTo("Payments");
        assertThat(envelope.ownershipStatus()).isEqualTo("OWNED");
        assertThat(envelope.reason()).isNull();
    }

    @Test
    void declaredResourceHasNoEnvelopeWhileWaveOff() {
        when(adapter.aiCanonical()).thenReturn(false);
        assertThat(service().forDeclaredResource(UUID.randomUUID())).isNull();
    }
}
