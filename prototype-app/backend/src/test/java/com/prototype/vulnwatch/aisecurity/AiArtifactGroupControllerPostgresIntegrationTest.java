package com.prototype.vulnwatch.aisecurity;

import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.prototype.vulnwatch.aisecurity.service.AiArtifactGroupService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityAccessService;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;

/** Asset dedup §17.5: AI artifact group reads, their happy path and the entitlement and authentication failures. */
@PostgresControllerIntegrationTest
@TestPropertySource(properties = {"app.asset-linking.enabled=false", "app.ai-artifact-groups.enabled=false"})
class AiArtifactGroupControllerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ai_artifact_group_controller");
    private static final String BASE = "/api/ai-security/artifact-groups";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private TenantService tenantService;
    @Autowired private TenantWorkRunner runner;
    @Autowired private AiArtifactGroupService groups;
    @Autowired private JdbcTemplate jdbc;

    /** Entitlement is the access service's decision; the mock grants it unless a test says otherwise. */
    @MockitoBean private AiSecurityAccessService accessService;

    @Test
    void entitledTenantsListGroupsAndOpenOne() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        String host = "mcp-" + UUID.randomUUID().toString().substring(0, 8) + ".example.com";
        runner.runScoped(tenant, () -> {
            for (String provider : new String[] {"AWS", "AZURE"}) {
                jdbc.update("""
                        INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name,
                               account_id, region, attributes_json, first_observed_at, last_observed_at)
                        VALUES (?, ?, ?, 'MCP_SERVER', 'AWS_AGENTCORE_MCP_SERVER', ?, 'acct', 'us-east-1',
                               jsonb_build_object('endpointHost', ?::text), now(), now())
                        """, UUID.randomUUID(), provider, "server/" + UUID.randomUUID(), host, host);
            }
            groups.reconcile();
        });
        String id = runner.runScoped(tenant, () -> jdbc.queryForObject(
                "SELECT id::text FROM ai_artifact_group WHERE group_key = ?", String.class, "https://" + host));

        mockMvc.perform(authedGet(BASE).param("kind", "MCP_ENDPOINT"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id == '" + id + "')].memberCount").value(2));
        mockMvc.perform(authedGet(BASE + "/" + id))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.members.length()").value(2))
                .andExpect(jsonPath("$.group.attributes.providers.length()").value(2));
        mockMvc.perform(authedGet(BASE + "/" + UUID.randomUUID())).andExpect(status().isNotFound());
    }

    @Test
    void tenantsWithoutAiSecurityAreRefusedAndAnonymousCallersRejected() throws Exception {
        doThrow(new ResponseStatusException(HttpStatus.FORBIDDEN, "AI Security is not enabled for this tenant"))
                .when(accessService).assertEntitled(any());
        mockMvc.perform(authedGet(BASE)).andExpect(status().isForbidden());
        mockMvc.perform(get(BASE)).andExpect(status().isUnauthorized());
    }
}
