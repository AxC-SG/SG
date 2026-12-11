package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Asset dedup requirements §9.1, one test per rule. */
class HostIdentityNormalizerTest {

    @Test
    void trimsLowercasesAndStripsDomainPrefix() {
        HostIdentityNormalizer.HostName name = HostIdentityNormalizer.parse("  CORP\\Web-01.Corp-A.com ");
        assertThat(name.fqdn()).isEqualTo("web-01.corp-a.com");
        assertThat(name.shortHostname()).isEqualTo("web-01");
    }

    @Test
    void ipAddressIsNeverAHostnameAndIsNeverCutAtTheFirstDot() {
        // D1: 10.0.0.5 used to become "10".
        HostIdentityNormalizer.HostName v4 = HostIdentityNormalizer.parse("10.0.0.5");
        assertThat(v4.ip()).isEqualTo("10.0.0.5");
        assertThat(v4.shortHostname()).isNull();
        assertThat(v4.fqdn()).isNull();
        assertThat(HostIdentityNormalizer.shortHostname("10.0.0.5")).isNull();

        HostIdentityNormalizer.HostName v6 = HostIdentityNormalizer.parse("FE80::1");
        assertThat(v6.ip()).isEqualTo("fe80::1");
        assertThat(v6.shortHostname()).isNull();
    }

    @Test
    void malformedIpv6IsNotAnAddress() {
        assertThat(HostIdentityNormalizer.isIpAddress("a:b:")).isFalse();
        assertThat(HostIdentityNormalizer.isIpAddress("2001:db8::1")).isTrue();
        assertThat(HostIdentityNormalizer.isIpAddress("999.1.1.1")).isFalse();
    }

    @Test
    void ec2InstanceIdIsAnInstanceIdNotAHostname() {
        HostIdentityNormalizer.HostName name = HostIdentityNormalizer.parse("i-0abc123def4567890");
        assertThat(name.cloudInstanceId()).isEqualTo("i-0abc123def4567890");
        assertThat(name.shortHostname()).isNull();
    }

    @Test
    void awsSuffixesAreStripped() {
        assertThat(HostIdentityNormalizer.parse("ip-10-0-0-5.ec2.internal").fqdn()).isNull();
        assertThat(HostIdentityNormalizer.parse("ip-10-0-0-5.ec2.internal").shortHostname()).isEqualTo("ip-10-0-0-5");
        assertThat(HostIdentityNormalizer.parse("web-01.us-west-2.compute.internal").fqdn()).isEqualTo("web-01.us-west-2");
        assertThat(HostIdentityNormalizer.parse("ec2-54-1-2-3.compute-1.amazonaws.com").shortHostname()).isEqualTo("ec2-54-1-2-3");
    }

    @Test
    void fqdnKeepsItsDomainSoDifferentDomainsStayDifferent() {
        // D3: web-01.corp-a.com and web-01.corp-b.com must not collapse to one key.
        assertThat(HostIdentityNormalizer.parse("web-01.corp-a.com").fqdn())
                .isNotEqualTo(HostIdentityNormalizer.parse("web-01.corp-b.com").fqdn());
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "macbook-pro", "desktop", "ubuntu", "k8s-w1", "ip-10-0-0-5", "ec2-54-1-2-3",
            "00-1a-2b-3c-4d-5e", "001a2b3c4d5e", "ab", "i-0abc123def4567890"})
    void genericAndAmbiguousNamesAreNotMatchKeys(String name) {
        assertThat(HostIdentityNormalizer.usableAsMatchKey(name)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"walrus-server", "web-01", "sqlprod07", "k8s-worker-pool-a"})
    void specificNamesAreMatchKeys(String name) {
        assertThat(HostIdentityNormalizer.usableAsMatchKey(name)).isTrue();
    }

    @Test
    void blankInputGivesNothing() {
        assertThat(HostIdentityNormalizer.parse(null).shortHostname()).isNull();
        assertThat(HostIdentityNormalizer.parse("   ").shortHostname()).isNull();
        assertThat(HostIdentityNormalizer.usableAsMatchKey(null)).isFalse();
    }
}
