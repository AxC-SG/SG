package com.prototype.vulnwatch.client.http;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.InetAddress;
import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;

class OutboundHostPolicyTest {
    @Test void permitsOnlyTheDedicatedOsvDatasetBucket() {
        var policy=new OutboundHostPolicy("","",host -> new InetAddress[]{address("93.184.216.34")});
        assertDoesNotThrow(() -> policy.validate("osv",URI.create("https://osv-vulnerabilities.storage.googleapis.com/all.zip")));
        assertThrows(IllegalArgumentException.class,() -> policy.validate("osv",URI.create("https://other-bucket.storage.googleapis.com/all.zip")));
        assertThrows(IllegalArgumentException.class,() -> policy.validate("osv",URI.create("https://storage.googleapis.com/other-bucket/all.zip")));
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"fd00:ec2::254", "fc00::1", "64:ff9b::a9fe:a9fe", "::a9fe:a9fe", "::ffff:169.254.169.254", "2002:a9fe:a9fe::1", "2001:db8::1", "0.1.2.3", "240.0.0.1"})
    void rejectsSpecialAndEmbeddedAddresses(String value) {
        var policy = policyFor(Map.of("approved.example", new InetAddress[]{address(value)}));
        assertThrows(IllegalArgumentException.class, () -> policy.validate("provider", URI.create("https://approved.example/resource")));
    }

    @Test
    void permitsNativeGlobalIpv6() {
        var policy = policyFor(Map.of("approved.example", new InetAddress[]{address("2606:4700:4700::1111")}));
        assertDoesNotThrow(() -> policy.validate("provider", URI.create("https://approved.example/resource")));
    }

    @Test
    void acceptsOnlyApprovedHttpsHostAndPort() {
        OutboundHostPolicy policy = policyFor(Map.of("approved.example", new InetAddress[]{address("93.184.216.34")}));

        assertDoesNotThrow(() -> policy.validate("provider", URI.create("https://approved.example/resource")));
        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("provider", URI.create("http://approved.example/resource")));
        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("provider", URI.create("https://approved.example:8443/resource")));
        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("provider", URI.create("https://other.example/resource")));
    }

    @Test
    void rejectsPrivateAddressReturnedByDns() {
        OutboundHostPolicy policy = policyFor(Map.of("approved.example", new InetAddress[]{address("127.0.0.1")}));

        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("provider", URI.create("https://approved.example/resource")));
    }

    @Test
    void rejectsAnyBlockedAddressInMixedDnsAnswer() {
        OutboundHostPolicy policy = policyFor(Map.of(
                "approved.example", new InetAddress[]{address("93.184.216.34"), address("169.254.169.254")}));

        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("provider", URI.create("https://approved.example/resource")));
    }

    @Test
    void rejectsIpLiteralsEvenWhenTheyArePublic() {
        OutboundHostPolicy policy = policyFor(Map.of());

        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("provider", URI.create("https://93.184.216.34/resource")));
    }

    @Test
    void additionalHostsExtendTheDefaultCatalogueWithoutReplacingIt() {
        InetAddress[] publicAddress = {address("93.184.216.34")};
        var policy = new OutboundHostPolicy("", "cognito=login.example;nvd=mirror.example", host -> publicAddress);

        assertDoesNotThrow(() -> policy.validate("github", URI.create("https://api.github.com/repos")));
        assertDoesNotThrow(() -> policy.validate("resend", URI.create("https://api.resend.com/emails")));
        assertDoesNotThrow(() -> policy.validate("cognito", URI.create("https://login.example/oauth2/token")));
        assertDoesNotThrow(() -> policy.validate("nvd", URI.create("https://services.nvd.nist.gov/rest")));
        assertDoesNotThrow(() -> policy.validate("nvd", URI.create("https://mirror.example/rest")));
        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("cognito", URI.create("https://api.github.com/repos")));
    }

    @Test
    void entraDirectoryMayReachOnlyGraphAndTheLoginEndpoint() {
        InetAddress[] publicAddress = {address("93.184.216.34")};
        var policy = new OutboundHostPolicy("", "", host -> publicAddress);
        assertDoesNotThrow(() -> policy.validate("entra-directory", URI.create("https://graph.microsoft.com/v1.0/users/delta")));
        assertDoesNotThrow(() -> policy.validate("entra-directory", URI.create("https://login.microsoftonline.com/t/oauth2/v2.0/token")));
        assertThrows(IllegalArgumentException.class, () -> policy.validate("entra-directory", URI.create("https://graph.microsoft.com.evil.test/x")));
        assertThrows(IllegalArgumentException.class, () -> policy.validate("entra-directory", URI.create("https://api.github.com/x")));
        assertThrows(IllegalArgumentException.class, () -> policy.validate("entra-directory", URI.create("http://graph.microsoft.com/x")));
    }

    @Test
    void validateOktaAcceptsOnlyTheSourcesOwnOrgHostOverHttps() {
        InetAddress[] publicAddress = {address("93.184.216.34")};
        var policy = new OutboundHostPolicy("", "okta=login.corp.test", host -> publicAddress);
        assertDoesNotThrow(() -> policy.validateOkta(URI.create("https://acme.okta.com/api/v1/users?limit=200"), "acme.okta.com"));
        assertDoesNotThrow(() -> policy.validateOkta(URI.create("https://ACME.okta.com/oauth2/v1/token"), "acme.okta.com"));
        assertDoesNotThrow(() -> policy.validateOkta(URI.create("https://login.corp.test/api/v1/users"), "login.corp.test"));
        // The org URL stored with the source is the only host, even when another Okta host is valid.
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://other.okta.com/api/v1/users?after=1"), "acme.okta.com"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://evil-okta.com/api/v1/users"), "evil-okta.com"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://okta.com.evil.test/api/v1/users"), "okta.com.evil.test"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://okta.com/api/v1/users"), "okta.com"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://93.184.216.34/api/v1/users"), "93.184.216.34"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://[2001:db8::1]/api/v1/users"), "[2001:db8::1]"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("http://acme.okta.com/api/v1/users"), "acme.okta.com"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://acme.okta.com:8443/api/v1/users"), "acme.okta.com"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://user@acme.okta.com/api/v1/users"), "acme.okta.com"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateOkta(URI.create("https://acme.okta.com/api/v1/users"), null));
    }

    @Test
    void anOktaApprovalBelongsToTheRequestsThreadAndEndsWithIt() throws Exception {
        // STRIDE finding 4: one tenant's approved Okta host must never open the transport for another request.
        InetAddress[] publicAddress = {address("93.184.216.34")};
        var policy = new OutboundHostPolicy("", "", host -> publicAddress);
        policy.validateOkta(URI.create("https://acme.okta.com/x"), "acme.okta.com");
        assertDoesNotThrow(() -> policy.validateAny(URI.create("https://acme.okta.com/x")));

        java.util.concurrent.atomic.AtomicReference<Throwable> otherThread = new java.util.concurrent.atomic.AtomicReference<>();
        Thread other = new Thread(() -> {
            try {
                policy.validateAny(URI.create("https://acme.okta.com/x"));
            } catch (Throwable failure) {
                otherThread.set(failure);
            }
        });
        other.start();
        other.join();
        org.junit.jupiter.api.Assertions.assertInstanceOf(IllegalArgumentException.class, otherThread.get(),
                "another thread's request must not reuse the approval");

        policy.clearOktaApprovals();
        assertThrows(IllegalArgumentException.class, () -> policy.validateAny(URI.create("https://acme.okta.com/x")));
        assertThrows(IllegalArgumentException.class, () -> policy.resolveForConnection("acme.okta.com"));
    }

    @Test
    void validateOktaKeepsThePrivateAddressGuardAndOnlyApprovedHostsReachTheTransport() {
        var privatePolicy = new OutboundHostPolicy("", "", host -> new InetAddress[]{address("10.0.0.5")});
        assertThrows(IllegalArgumentException.class, () -> privatePolicy.validateOkta(URI.create("https://acme.okta.com/api/v1/users"), "acme.okta.com"));
        assertThrows(IllegalArgumentException.class, () -> privatePolicy.resolveForConnection("acme.okta.com"));

        InetAddress[] publicAddress = {address("93.184.216.34")};
        var policy = new OutboundHostPolicy("", "", host -> publicAddress);
        // No Okta host is reachable until a source's own host was validated; then only that host is, and still never by wildcard.
        assertThrows(IllegalArgumentException.class, () -> policy.validateAny(URI.create("https://acme.okta.com/x")));
        policy.validateOkta(URI.create("https://acme.okta.com/x"), "acme.okta.com");
        assertDoesNotThrow(() -> policy.validateAny(URI.create("https://acme.okta.com/x")));
        assertDoesNotThrow(() -> policy.resolveForConnection("acme.okta.com"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateAny(URI.create("https://other.okta.com/x")));
        assertThrows(IllegalArgumentException.class, () -> policy.resolveForConnection("other.okta.com"));
        assertThrows(IllegalArgumentException.class, () -> policy.validate("okta", URI.create("https://acme.okta.com/x")));
    }

    @Test
    void additionalHostsApplyOnTopOfAnExplicitReplacementList() {
        InetAddress[] publicAddress = {address("93.184.216.34")};
        var policy = new OutboundHostPolicy("provider=approved.example", "jira=acme.atlassian.example", host -> publicAddress);

        assertDoesNotThrow(() -> policy.validate("provider", URI.create("https://approved.example/resource")));
        assertDoesNotThrow(() -> policy.validate("jira", URI.create("https://acme.atlassian.example/rest")));
        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("github", URI.create("https://api.github.com/repos")));
    }

    @Test
    void additionalHostsKeepTheSameHostRules() {
        InetAddress[] privateAddress = {address("10.0.0.5")};
        var policy = new OutboundHostPolicy("", "cognito=internal.example,93.184.216.34,*.example", host -> privateAddress);

        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("cognito", URI.create("https://internal.example/token")));
        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("cognito", URI.create("https://93.184.216.34/token")));
        assertThrows(IllegalArgumentException.class,
                () -> policy.validate("cognito", URI.create("https://any.example/token")));
    }

    private OutboundHostPolicy policyFor(Map<String, InetAddress[]> answers) {
        return new OutboundHostPolicy("provider=approved.example", host -> answers.getOrDefault(host, new InetAddress[0]));
    }

    private InetAddress address(String value) {
        try {
            return InetAddress.getByName(value);
        } catch (java.net.UnknownHostException ex) {
            throw new IllegalStateException(ex);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"acme.okta.com", "acme.oktapreview.com", "acme.okta-emea.com", "a.b.okta.com", "acme-1.okta.com"})
    void oktaDomainHostsAreAccepted(String host) {
        org.junit.jupiter.api.Assertions.assertTrue(OutboundHostPolicy.isOktaDomainHost(host));
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"evil-okta.com", "okta.com.evil.test", "okta.com", "oktapreview.com", ".okta.com", "a..okta.com",
            "-a.okta.com", "10.0.0.1", "::1", "acme.okta.com.evil.test", "acmeokta.com", ""})
    void otherHostsAreNotOktaDomainHosts(String host) {
        org.junit.jupiter.api.Assertions.assertFalse(OutboundHostPolicy.isOktaDomainHost(host));
    }

    @Test
    void oktaOrgHostAlsoAcceptsExactHostsListedUnderOktaInTheAdditionalHosts() {
        OutboundHostPolicy policy = new OutboundHostPolicy("test=example.test", "okta=Login.Corp.test;jira=jira.corp.test");
        org.junit.jupiter.api.Assertions.assertTrue(policy.isOktaOrgHost("login.corp.test"));
        org.junit.jupiter.api.Assertions.assertTrue(policy.isOktaOrgHost("acme.okta.com"));
        org.junit.jupiter.api.Assertions.assertFalse(policy.isOktaOrgHost("jira.corp.test"));
        org.junit.jupiter.api.Assertions.assertFalse(policy.isOktaOrgHost("sub.login.corp.test"));
    }
}
