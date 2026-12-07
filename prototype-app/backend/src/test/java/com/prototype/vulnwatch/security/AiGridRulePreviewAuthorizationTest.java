package com.prototype.vulnwatch.security;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.prototype.vulnwatch.aisecurity.controller.AiGridRulePreviewController;
import com.prototype.vulnwatch.aisecurity.service.AiGridRulePreviewService;
import com.prototype.vulnwatch.config.ApiKeyAuthenticationFilter;
import com.prototype.vulnwatch.config.RequestCorrelationFilter;
import com.prototype.vulnwatch.config.SecurityConfig;
import com.prototype.vulnwatch.controller.ApiExceptionHandler;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.TenantRepository;
import com.prototype.vulnwatch.service.AuthenticatedTenantActor;
import com.prototype.vulnwatch.service.JwtTenantAuthenticationService;
import com.prototype.vulnwatch.service.OperationalMetricsService;
import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantSupportGrantService;
import com.prototype.vulnwatch.service.WorkspaceService;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = AiGridRulePreviewController.class,
        excludeAutoConfiguration = UserDetailsServiceAutoConfiguration.class)
@Import({SecurityConfig.class, ApiKeyAuthenticationFilter.class, RequestCorrelationFilter.class,
        ApiExceptionHandler.class, RequestActorService.class})
class AiGridRulePreviewAuthorizationTest {
    private static final String BASE = "/api/platform/ai-grid/validation";

    @Autowired private MockMvc mockMvc;
    @MockitoBean private AiGridRulePreviewService previews;
    @MockitoBean private TenantService tenantService;
    @MockitoBean private TenantRepository tenantRepository;
    @MockitoBean private WorkspaceService workspaceService;
    @MockitoBean private JwtDecoder jwtDecoder;
    @MockitoBean private JwtTenantAuthenticationService jwtAuthentication;
    @MockitoBean private TenantSupportGrantService tenantSupportGrantService;
    @MockitoBean private OperationalMetricsService operationalMetricsService;

    private final UUID tenantId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        Tenant tenant = new Tenant();
        tenant.setId(tenantId);
        tenant.setName("AI Grid tenant");
        tenant.setStatus("ACTIVE");
        when(tenantRepository.findById(tenantId)).thenReturn(Optional.of(tenant));
    }

    @Test
    void platformOwnerCanStartEndAndReadAPreview() throws Exception {
        authenticate("owner.jwt", "owner", "PLATFORM_OWNER");
        UUID id = UUID.randomUUID();
        call("owner.jwt", id, 200);
        verify(previews).start(eq("RULE"), any(), eq("owner"));
        verify(previews).end(id, "owner");
        verify(previews).results(id, tenantId);
    }

    @Test
    void tenantAdminCannotUsePreviews() throws Exception {
        authenticate("admin.jwt", "admin", "TENANT_ADMIN");
        call("admin.jwt", UUID.randomUUID(), 403);
        verifyNoInteractions(previews);
    }

    private void call(String token, UUID id, int expected) throws Exception {
        String bearer = "Bearer " + token;
        mockMvc.perform(post(BASE + "/policies/RULE/previews").header("Authorization", bearer)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"version\":\"2.0.0\",\"note\":\"n\",\"targetTenantIds\":[\"" + tenantId + "\"]}"))
                .andExpect(status().is(expected));
        mockMvc.perform(post(BASE + "/previews/" + id + "/end").header("Authorization", bearer))
                .andExpect(status().is(expected));
        mockMvc.perform(get(BASE + "/previews/" + id + "/results").param("tenantId", tenantId.toString())
                .header("Authorization", bearer)).andExpect(status().is(expected));
    }

    private void authenticate(String token, String userId, String role) {
        Jwt jwt = Jwt.withTokenValue(token).header("alg", "none").subject(userId)
                .claim("roles", List.of(role)).build();
        when(jwtDecoder.decode(token)).thenReturn(jwt);
        when(jwtAuthentication.authenticate(eq(jwt), anyString())).thenReturn(new AuthenticatedTenantActor(
                userId, UUID.randomUUID(), userId + "@example.com", userId, tenantId,
                "AI Grid tenant", null, Set.of(role)));
    }
}
