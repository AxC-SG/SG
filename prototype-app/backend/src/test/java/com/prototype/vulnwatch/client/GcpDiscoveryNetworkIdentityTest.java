package com.prototype.vulnwatch.client;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

/** Asset dedup §7.2: GCP {@code networkIP} and {@code natIP} become identity signals. */
class GcpDiscoveryNetworkIdentityTest {

    @Test
    void readsInternalAndExternalAddressesOfEveryNic() throws Exception {
        var nics = new ObjectMapper().readTree("""
                [{"networkIP":"10.128.0.2","accessConfigs":[{"natIP":"34.1.2.3"}]},
                 {"networkIP":"10.129.0.2","accessConfigs":[]},
                 {"networkIP":"10.128.0.2"}]""");
        assertThat(GcpDiscoveryClient.ipAddresses(nics)).containsExactly("10.128.0.2", "34.1.2.3", "10.129.0.2");
    }
}
