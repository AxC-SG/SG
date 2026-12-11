package com.prototype.vulnwatch.client;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.ec2.model.Instance;
import software.amazon.awssdk.services.ec2.model.InstanceNetworkInterface;
import software.amazon.awssdk.services.ec2.model.InstanceNetworkInterfaceAssociation;
import software.amazon.awssdk.services.ec2.model.InstancePrivateIpAddress;

/** Asset dedup §7.2: EC2 ENI MACs and addresses become identity signals. */
class AwsDiscoveryNetworkIdentityTest {

    @Test
    void readsEveryEniMacAndAddressOnce() {
        Instance instance = Instance.builder()
                .instanceId("i-0abc123def4567890")
                .privateIpAddress("10.0.0.5")
                .publicIpAddress("54.1.2.3")
                .networkInterfaces(
                        InstanceNetworkInterface.builder().macAddress("0a:1b:2c:3d:4e:5f").privateIpAddresses(
                                InstancePrivateIpAddress.builder().privateIpAddress("10.0.0.5")
                                        .association(InstanceNetworkInterfaceAssociation.builder().publicIp("54.1.2.3").build()).build(),
                                InstancePrivateIpAddress.builder().privateIpAddress("10.0.0.6").build()).build(),
                        InstanceNetworkInterface.builder().macAddress("0a:1b:2c:3d:4e:60").build())
                .build();

        assertThat(AwsDiscoveryClient.macAddresses(instance)).containsExactly("0a:1b:2c:3d:4e:5f", "0a:1b:2c:3d:4e:60");
        assertThat(AwsDiscoveryClient.ipAddresses(instance)).containsExactly("10.0.0.5", "54.1.2.3", "10.0.0.6");
    }

    @Test
    void instancesWithoutInterfacesHaveNoSignals() {
        Instance instance = Instance.builder().instanceId("i-0abc123def4567890").build();
        assertThat(AwsDiscoveryClient.macAddresses(instance)).isEmpty();
        assertThat(AwsDiscoveryClient.ipAddresses(instance)).isEmpty();
    }
}
