package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Asset dedup requirements §9.2 and D4. */
class IdentityExclusionsTest {

    @ParameterizedTest
    @ValueSource(strings = {"To be filled by O.E.M.", "Default string", "System Serial Number", "0", "None", "N/A",
            "123456789", "00000000", "XXXXXXXX", "  ", "abc"})
    void genericSerialsAreExcluded(String serial) {
        assertThat(IdentityExclusions.usableSerial(serial)).isNull();
    }

    @Test
    void realSerialsAreNormalized() {
        assertThat(IdentityExclusions.usableSerial(" C02XK1ABJG5H ")).isEqualTo("c02xk1abjg5h");
        assertThat(IdentityExclusions.usableSerial("VMware-56 4d 8a 1b")).isEqualTo("vmware-56 4d 8a 1b");
        assertThat(IdentityExclusions.usableSerial(null)).isNull();
    }

    @Test
    void zeroAndAllFBiosUuidsAreExcluded() {
        assertThat(IdentityExclusions.usableBiosUuid("00000000-0000-0000-0000-000000000000")).isNull();
        assertThat(IdentityExclusions.usableBiosUuid("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")).isNull();
        assertThat(IdentityExclusions.usableBiosUuid("4C4C4544-0051-3010-8052-B4C04F4A4E32"))
                .isEqualTo("4c4c4544-0051-3010-8052-b4c04f4a4e32");
    }

    @Test
    void genericLocallyAdministeredAndMulticastMacsAreExcluded() {
        assertThat(IdentityExclusions.usableMac("00:00:00:00:00:00")).isNull();
        assertThat(IdentityExclusions.usableMac("FF:FF:FF:FF:FF:FF")).isNull();
        assertThat(IdentityExclusions.usableMac("02:42:ac:11:00:02")).isNull();
        assertThat(IdentityExclusions.usableMac("0a:00:27:00:00:00")).isNull();
        assertThat(IdentityExclusions.usableMac("01:00:5e:00:00:01")).isNull();
        assertThat(IdentityExclusions.usableMac("not-a-mac")).isNull();
        assertThat(IdentityExclusions.usableMac("00-1A-2B-3C-4D-5E")).isEqualTo("001a2b3c4d5e");
    }

    @Test
    void bogonAndPrivateAddressesAreClassified() {
        assertThat(IdentityExclusions.isBogonIp("127.0.0.1")).isTrue();
        assertThat(IdentityExclusions.isBogonIp("169.254.1.1")).isTrue();
        assertThat(IdentityExclusions.isBogonIp("::1")).isTrue();
        assertThat(IdentityExclusions.isBogonIp("10.0.0.5")).isFalse();
        assertThat(IdentityExclusions.isPrivateIp("10.0.0.5")).isTrue();
        assertThat(IdentityExclusions.isPrivateIp("172.20.1.1")).isTrue();
        assertThat(IdentityExclusions.isPrivateIp("192.168.1.1")).isTrue();
        assertThat(IdentityExclusions.isPrivateIp("8.8.8.8")).isFalse();
    }
}
