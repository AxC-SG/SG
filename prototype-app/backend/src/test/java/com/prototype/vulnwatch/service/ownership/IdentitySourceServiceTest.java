package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.ServiceNowDirectoryClient;
import com.prototype.vulnwatch.client.http.OutboundHostPolicy;
import com.prototype.vulnwatch.security.tenantkey.TenantDataCipher;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.ServiceNowSourceRequest;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderRegistry;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

class IdentitySourceServiceTest {

    private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
    private final ServiceNowDirectoryClient client = mock(ServiceNowDirectoryClient.class);
    private final DirectoryService directory = mock(DirectoryService.class);
    private static final String GUID = "11111111-2222-3333-4444-555555555555";
    private final OutboundHostPolicy hosts = OutboundHostPolicy.forTests();
    private final IdentitySourceService off = service(false, false, false);
    private final IdentitySourceService serviceNowOnly = service(true, false, false);

    private IdentitySourceService service(boolean serviceNow, boolean entra, boolean okta) {
        return new IdentitySourceService(jdbc, directory, mock(TenantDataCipher.class), mock(AuditEventService.class), hosts, client,
                mock(OwnershipClaimService.class), mock(DirectoryImportService.class), new ObjectMapper(),
                new DirectoryProviderRegistry(List.of()), serviceNow, entra, okta);
    }

    @Test
    void configuringTestingPreviewingEnablingAndResumingAreRefusedWhileTheSwitchIsOff() {
        ServiceNowSourceRequest req = new ServiceNowSourceRequest("Acme", "https://acme.service-now.com", "BASIC", "svc", "s", null, null, 0L);
        UUID id = UUID.randomUUID();

        assertConflict(() -> off.create(req, "admin"));
        assertConflict(() -> off.update(id, req, "admin"));
        assertConflict(() -> off.testConnection(id, "admin"));
        assertConflict(() -> off.resume(id, "admin"));
        assertConflict(() -> off.preview(id, "admin"));
        assertConflict(() -> off.enable(id, "token", "admin"));
        assertConflict(() -> off.syncNow(id, true, "admin"));
        verifyNoInteractions(jdbc, directory, client);
    }

    @Test
    void filtersAreValidatedPerContractTableAndBlankFiltersDropped() {
        assertThat(IdentitySourceService.filters(Map.of("sys_user", " active=true ", "sys_user_group", "  ")))
                .isEqualTo(Map.of("sys_user", "active=true"));
        assertThatThrownBy(() -> IdentitySourceService.filters(Map.of("sys_user", "x^NQy")))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
        assertThatThrownBy(() -> IdentitySourceService.filters(Map.of("cmdb_ci", "active=true")))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
    }

    private static void assertConflict(Runnable action) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(ResponseStatusException.class,
                ex -> assertThat(ex.getStatusCode().value()).isEqualTo(409));
    }

    @Test
    void kindFlagOffReturns409() {
        EntraSourceRequest entra = new EntraSourceRequest("Entra", GUID, GUID, "secret", null, null, null);
        OktaSourceRequest okta = new OktaSourceRequest("Okta", "https://acme.okta.com", "cid", null, "token", null, null, null);

        assertThatThrownBy(() -> serviceNowOnly.create(entra, "admin")).isInstanceOfSatisfying(SourceUnavailableException.class, ex -> {
            assertThat(ex.getStatusCode().value()).isEqualTo(409);
            assertThat(ex.code()).isEqualTo("SOURCE_KIND_DISABLED");
        });
        assertConflict(() -> serviceNowOnly.create(okta, "admin"));
        assertConflict(() -> serviceNowOnly.update(UUID.randomUUID(), entra, "admin"));
        verifyNoInteractions(jdbc, directory);
    }

    @Test
    void oktaSourceRejectsNonHttpsOrgUrl() {
        for (String bad : List.of("http://acme.okta.com", "https://evil-okta.com", "https://okta.com.evil.test", "https://okta.com",
                "https://127.0.0.1", "https://[::1]", "https://acme.okta.com:8443", "https://user@acme.okta.com", "https://acme.okta.com/x",
                "https://acme.okta.com/?a=b", "https://.okta.com", "https://acme.okta.com.", "ftp://acme.okta.com", "acme.okta.com", "")) {
            assertThatThrownBy(() -> okta(bad, "tok")).as(bad).isInstanceOfSatisfying(ResponseStatusException.class,
                    ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
        }
        assertThat(okta("https://acme.okta.com", "tok").scope().get("orgUrl")).isEqualTo("https://acme.okta.com");
        assertThat(okta("https://Acme.OktaPreview.com/", "tok").scope().get("orgUrl")).isEqualTo("https://acme.oktapreview.com");
        assertThat(okta("https://acme.okta-emea.com", "tok").scope().get("orgUrl")).isEqualTo("https://acme.okta-emea.com");
    }

    @Test
    void oktaCustomDomainIsAcceptedOnlyWhenListedUnderOktaInTheAdditionalHosts() {
        OutboundHostPolicy withCustom = new OutboundHostPolicy("test=example.test", "okta=login.corp.test;jira=jira.corp.test");
        assertThat(ProviderSourceValidation.oktaOrgUrl("https://login.corp.test", withCustom)).isEqualTo("https://login.corp.test");
        assertThatThrownBy(() -> ProviderSourceValidation.oktaOrgUrl("https://jira.corp.test", withCustom))
                .isInstanceOf(ResponseStatusException.class);
        assertThatThrownBy(() -> ProviderSourceValidation.oktaOrgUrl("https://other.corp.test", withCustom))
                .isInstanceOf(ResponseStatusException.class);
    }

    @Test
    void oktaNeedsExactlyOneOfPrivateKeyAndApiToken() {
        String key = "-----BEGIN PRIVATE KEY-----\n" + generatedPkcs8() + "\n-----END PRIVATE KEY-----";
        assertBad(() -> ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", "cid", key, "tok", null, null, 0L), true, hosts));
        assertBad(() -> ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", "cid", null, null, null, null, 0L), true, hosts));
        assertBad(() -> ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", "cid", "not a pem", null, null, null, 0L), true, hosts));
        assertBad(() -> ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", "cid",
                "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", null, null, null, 0L), true, hosts));
        assertBad(() -> ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", null, key, null, null, null, 0L), true, hosts));
        var withKey = ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", "cid", key, null, null, null, 0L), true, hosts);
        assertThat(withKey.secrets()).containsOnlyKeys("privateKeyPem");
        assertThat(withKey.scope()).containsEntry("authMode", "PRIVATE_KEY").doesNotContainValue(key);
        var withToken = ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", null, null, "tok", null, null, 0L), true, hosts);
        assertThat(withToken.secrets()).containsOnlyKeys("apiToken");
        assertThat(withToken.scope()).containsEntry("authMode", "API_TOKEN");
    }

    @Test
    void oktaAcceptsAPrivateKeyPastedOnASingleLineFromAPasswordField() {
        String body = generatedPkcs8().replaceAll("\\s", "");
        String singleLine = "-----BEGIN PRIVATE KEY----- " + body + " -----END PRIVATE KEY-----";
        var saved = ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", "cid", singleLine, null, null, null, 0L), true, hosts);
        assertThat(saved.secrets()).containsOnlyKeys("privateKeyPem");
        String glued = "-----BEGIN PRIVATE KEY-----" + body + "-----END PRIVATE KEY-----";
        assertThat(ProviderSourceValidation.okta(new OktaSourceRequest("Okta", "https://acme.okta.com", "cid", glued, null, null, null, 0L), true, hosts)
                .secrets()).containsOnlyKeys("privateKeyPem");
    }

    @ParameterizedTest
    @ValueSource(strings = {"not-a-guid", "contoso", "-bad.example.com", "a..com", "https://contoso.com"})
    void entraRejectsAMalformedDirectoryId(String tenantId) {
        assertBad(() -> ProviderSourceValidation.entra(new EntraSourceRequest("E", tenantId, GUID, "s", null, null, 0L), true));
    }

    @Test
    void entraValidatesIdsAndScopesGroups() {
        assertBad(() -> ProviderSourceValidation.entra(new EntraSourceRequest("E", GUID, "app", "s", null, null, 0L), true));
        assertBad(() -> ProviderSourceValidation.entra(new EntraSourceRequest("E", GUID, GUID, null, null, null, 0L), true));
        assertBad(() -> ProviderSourceValidation.entra(new EntraSourceRequest("E", GUID, GUID, "s", List.of("not-a-guid"), null, 0L), true));
        var ok = ProviderSourceValidation.entra(new EntraSourceRequest("E", "Contoso.com", GUID.toUpperCase(), " s3 ",
                List.of(GUID, GUID.toUpperCase(), " "), null, 0L), true);
        assertThat(ok.scope()).containsEntry("directoryTenantId", "contoso.com").containsEntry("clientId", GUID)
                .containsEntry("groupIds", List.of(GUID));
        assertThat(ok.secrets()).isEqualTo(Map.of("clientSecret", "s3"));
        assertThat(ok.scope().toString()).doesNotContain("s3");
        assertThat(new EntraSourceRequest("E", GUID, GUID, "topsecret", null, null, 0L).toString()).doesNotContain("topsecret");
        assertThat(new OktaSourceRequest("O", "u", "c", "pem-secret", "tok-secret", null, null, 0L).toString())
                .doesNotContain("pem-secret").doesNotContain("tok-secret");
    }

    private ProviderSourceValidation.Validated okta(String url, String token) {
        return ProviderSourceValidation.okta(new OktaSourceRequest("Okta", url, null, null, token, null, null, 0L), true, hosts);
    }

    private static String generatedPkcs8() {
        try {
            var generator = java.security.KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return java.util.Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
        } catch (java.security.GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static void assertBad(Runnable action) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(ResponseStatusException.class,
                ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
    }
}
