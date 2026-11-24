package com.prototype.vulnwatch.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.service.RequestActor;
import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.Preview;
import com.prototype.vulnwatch.service.ownership.IdentitySourceService.SyncRequest;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;

class IdentitySourceControllerTest {

    @Test
    void previewResponsesAreNeverCached() {
        IdentitySourceService sources = mock(IdentitySourceService.class);
        RequestActorService actors = mock(RequestActorService.class);
        when(actors.currentActor()).thenReturn(new RequestActor("admin-1", false, UUID.randomUUID(), "Acme"));
        UUID id = UUID.randomUUID();
        Preview preview = new Preview(true, null, "Preview complete", List.of(), "token", null);
        when(sources.preview(id, "admin-1")).thenReturn(preview);

        var response = new IdentitySourceController(sources, actors).preview(id);

        assertThat(response.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(response.getHeaders().getFirst(HttpHeaders.PRAGMA)).isEqualTo("no-cache");
        assertThat(response.getBody()).isSameAs(preview);
    }

    @Test
    void syncNowQueuesARunAndReturnsAcceptedWithAnIncrementalDefault() {
        IdentitySourceService sources = mock(IdentitySourceService.class);
        RequestActorService actors = mock(RequestActorService.class);
        when(actors.currentActor()).thenReturn(new RequestActor("admin-1", false, UUID.randomUUID(), "Acme"));
        UUID id = UUID.randomUUID();
        SyncRequest complete = new SyncRequest(UUID.randomUUID(), true);
        SyncRequest incremental = new SyncRequest(UUID.randomUUID(), false);
        when(sources.syncNow(id, true, "admin-1")).thenReturn(complete);
        when(sources.syncNow(id, false, "admin-1")).thenReturn(incremental);
        IdentitySourceController controller = new IdentitySourceController(sources, actors);

        var response = controller.sync(id, new IdentitySourceController.SyncNowRequest(true));
        assertThat(response.getStatusCode().value()).isEqualTo(202);
        assertThat(response.getBody()).isSameAs(complete);
        assertThat(controller.sync(id, null).getBody()).isSameAs(incremental);
    }

    @Test
    void createDispatchesOnKindAndDefaultsToServiceNow() throws Exception {
        IdentitySourceService sources = mock(IdentitySourceService.class);
        RequestActorService actors = mock(RequestActorService.class);
        when(actors.currentActor()).thenReturn(new RequestActor("admin-1", false, UUID.randomUUID(), "Acme"));
        IdentitySourceController controller = new IdentitySourceController(sources, actors);
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();

        controller.create(mapper.readTree("{\"displayName\":\"S\",\"instanceUrl\":\"https://a.service-now.com\",\"secret\":\"x\"}"));
        controller.create(mapper.readTree("{\"kind\":\"entra\",\"displayName\":\"E\",\"directoryTenantId\":\"t\",\"clientId\":\"c\",\"clientSecret\":\"x\",\"groupIds\":[\"g\"]}"));
        controller.create(mapper.readTree("{\"kind\":\"OKTA\",\"displayName\":\"O\",\"orgUrl\":\"https://a.okta.com\",\"apiToken\":\"x\",\"unknown\":1}"));

        var captor = org.mockito.ArgumentCaptor.forClass(com.prototype.vulnwatch.service.ownership.SourceRequest.class);
        org.mockito.Mockito.verify(sources, org.mockito.Mockito.times(3)).create(captor.capture(), org.mockito.ArgumentMatchers.eq("admin-1"));
        assertThat(captor.getAllValues()).extracting(r -> r.kind()).containsExactly("SERVICENOW", "ENTRA", "OKTA");
        assertThat(captor.getAllValues().get(1)).isInstanceOfSatisfying(com.prototype.vulnwatch.service.ownership.EntraSourceRequest.class,
                r -> assertThat(r.groupIds()).containsExactly("g"));
        assertThat(captor.getAllValues().get(2)).isInstanceOfSatisfying(com.prototype.vulnwatch.service.ownership.OktaSourceRequest.class,
                r -> assertThat(r.orgUrl()).isEqualTo("https://a.okta.com"));
    }

    @Test
    void anUnknownKindIsABadRequestAndAKindChangeOnUpdateIsRefused() throws Exception {
        IdentitySourceService sources = mock(IdentitySourceService.class);
        RequestActorService actors = mock(RequestActorService.class);
        IdentitySourceController controller = new IdentitySourceController(sources, actors);
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        UUID id = UUID.randomUUID();
        when(sources.get(id)).thenReturn(java.util.Optional.of(new IdentitySourceService.SourceView(id, "ENTRA", "E", null, null, true,
                java.util.Map.of(), java.util.Map.of(), "PT24H", "DISABLED", null, null, null, 1L)));

        org.assertj.core.api.Assertions.assertThatThrownBy(() -> controller.create(mapper.readTree("{\"kind\":\"LDAP\"}")))
                .isInstanceOfSatisfying(org.springframework.web.server.ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(400));
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> controller.update(id, mapper.readTree("{\"kind\":\"OKTA\"}")))
                .isInstanceOfSatisfying(org.springframework.web.server.ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(409));
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> controller.update(UUID.randomUUID(), mapper.readTree("{}")))
                .isInstanceOfSatisfying(org.springframework.web.server.ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(404));
    }
}
