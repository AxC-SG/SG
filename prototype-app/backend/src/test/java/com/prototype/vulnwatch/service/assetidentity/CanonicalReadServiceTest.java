package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Decision D-3: the canonical owner is the member owner won by the highest-priority source. */
class CanonicalReadServiceTest {

    private static final UUID CMDB = UUID.randomUUID();
    private static final UUID CLOUD = UUID.randomUUID();
    private static final UUID TEAM_A = UUID.randomUUID();
    private static final UUID TEAM_B = UUID.randomUUID();

    @Test
    void serviceNowBeatsACloudTag() {
        CanonicalReadService.CanonicalOwner owner = CanonicalReadService.chooseOwner(List.of(
                new Object[] {CLOUD, "OWNED", TEAM_B, "CLOUD_TAG", "Team B"},
                new Object[] {CMDB, "OWNED", TEAM_A, "SERVICENOW", "Team A"}));
        assertThat(owner.status()).isEqualTo("OWNED");
        assertThat(owner.teamId()).isEqualTo(TEAM_A);
        assertThat(owner.teamName()).isEqualTo("Team A");
        assertThat(owner.fromAssetId()).isEqualTo(CMDB);
    }

    @Test
    void twoTeamsAtTheSamePriorityAreAConflict() {
        CanonicalReadService.CanonicalOwner owner = CanonicalReadService.chooseOwner(List.of(
                new Object[] {CLOUD, "OWNED", TEAM_B, "SERVICENOW", "Team B"},
                new Object[] {CMDB, "OWNED", TEAM_A, "SERVICENOW", "Team A"}));
        assertThat(owner.status()).isEqualTo("CONFLICT");
        assertThat(owner.teamId()).isNull();
        assertThat(owner.conflictingTeamIds()).containsExactly(TEAM_B, TEAM_A);
    }

    @Test
    void unownedWhenNoMemberIsOwned() {
        assertThat(CanonicalReadService.chooseOwner(List.<Object[]>of(new Object[] {CMDB, "UNOWNED", null, null, null})).status())
                .isEqualTo("UNOWNED");
        assertThat(CanonicalReadService.chooseOwner(List.<Object[]>of()).status()).isEqualTo("UNOWNED");
    }
}
