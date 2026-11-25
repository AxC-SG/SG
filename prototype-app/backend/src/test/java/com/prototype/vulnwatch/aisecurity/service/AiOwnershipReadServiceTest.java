package com.prototype.vulnwatch.aisecurity.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService.OwnershipEnvelope;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Summary;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AiOwnershipReadServiceTest {

    private final OwnershipReadAdapter adapter = mock(OwnershipReadAdapter.class);
    private final AiOwnershipReadService service = new AiOwnershipReadService(adapter);

    private static Summary owned(UUID id, String team) {
        return new Summary(id, UUID.randomUUID(), team == null ? null : UUID.randomUUID(), team, team == null ? "UNOWNED" : "OWNED",
                null, null, "MANUAL", null, null, 0);
    }

    @Test
    void envelopesCarryTheEffectiveOwner() {
        UUID owned = UUID.randomUUID(), unowned = UUID.randomUUID();
        when(adapter.forAiArtifacts(anyList())).thenReturn(Map.of(owned, owned(owned, "Payments"), unowned, owned(unowned, null)));

        Map<UUID, OwnershipEnvelope> out = service.envelopes(List.of(owned, unowned));

        assertThat(out.get(owned).ownershipStatus()).isEqualTo("OWNED");
        assertThat(out.get(owned).ownerTeam()).isEqualTo("Payments");
        assertThat(out.get(owned).ownerSource()).isEqualTo("MANUAL");
        assertThat(out.get(unowned).ownershipStatus()).isEqualTo("UNOWNED");
        assertThat(out.get(unowned).ownerTeam()).isNull();
    }

    @Test
    void findingOwnerLabelsNameTheTeamConflictOrUnowned() {
        UUID owned = UUID.randomUUID(), conflict = UUID.randomUUID(), unowned = UUID.randomUUID();
        when(adapter.forFindings(anyList())).thenReturn(List.of(owned(owned, "Payments"),
                new Summary(conflict, null, null, null, "CONFLICT", null, null, null, null, null, null), owned(unowned, null)));

        assertThat(service.findingOwnerLabels(List.of(owned, conflict, unowned)))
                .containsEntry(owned, "Payments").containsEntry(conflict, "CONFLICT").containsEntry(unowned, "UNOWNED");
    }

    @Test
    void unlinkedDeclaredResourceShowsReason() {
        OwnershipEnvelope envelope = service.forDeclaredResource(null);
        assertThat(envelope.ownershipStatus()).isEqualTo("UNOWNED");
        assertThat(envelope.ownerTeam()).isNull();
        assertThat(envelope.reason()).isEqualTo("not linked to an AI artifact");
    }

    @Test
    void declaredResourceShowsLinkedArtifactOwner() {
        UUID artifact = UUID.randomUUID();
        when(adapter.forAiArtifacts(anyList())).thenReturn(Map.of(artifact, owned(artifact, "Payments")));
        OwnershipEnvelope envelope = service.forDeclaredResource(artifact);
        assertThat(envelope.ownerTeam()).isEqualTo("Payments");
        assertThat(envelope.ownershipStatus()).isEqualTo("OWNED");
        assertThat(envelope.reason()).isNull();
    }
}
