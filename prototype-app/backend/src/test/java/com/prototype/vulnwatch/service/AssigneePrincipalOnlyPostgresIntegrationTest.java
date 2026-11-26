package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.FindingResponse;
import com.prototype.vulnwatch.dto.FindingWorkflowUpdateRequest;
import com.prototype.vulnwatch.dto.FindingsFilter;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * Real-PostgreSQL proof for tenant V96: a finding's assignee and an investigation's lead are workspace members only.
 * The free-text columns are gone, the findings list projection carries the assignee principal, the list filters by it
 * and names it, and a free-text assignee is rejected.
 */
@PostgresIntegrationTest
class AssigneePrincipalOnlyPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("assignee_principal_only");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private FindingWorkflowService workflow;
    @Autowired private FindingQueryService queries;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;

    @BeforeEach
    void setUp() {
        String slug = "assignee-only-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void theFreeTextAssigneeAndLeadColumnsAreGoneAndTheProjectionCarriesThePrincipal() {
        assertThat(columns("findings")).doesNotContain("assigned_to").contains("assignee_principal_id");
        assertThat(columns("finding_list_projection")).doesNotContain("assigned_to").contains("assignee_principal_id");
        assertThat(columns("investigations")).doesNotContain("assigned_to").contains("lead_principal_id");
        assertThat(columns("investigation_runbook")).doesNotContain("lead_analyst").contains("lead_principal_id");
    }

    @Test
    void theListFiltersByTheAssigneePrincipalAndNamesIt() {
        UUID ada = member("Ada Analyst");
        UUID assigned = finding();
        UUID unassigned = finding();
        workflow.updateWorkflow(assigned, new FindingWorkflowUpdateRequest(null, null, null, null, null, "admin",
                null, null, null, ada));

        List<FindingResponse> byAssignee = queries.listByTenantCursor(tenant, null, 50, filter(ada, null)).items();
        assertThat(byAssignee).extracting(FindingResponse::id).containsExactly(assigned);
        assertThat(byAssignee.get(0).assigneePrincipalId()).isEqualTo(ada);
        assertThat(byAssignee.get(0).assigneeName()).isEqualTo("Ada Analyst");

        assertThat(queries.listByTenantCursor(tenant, null, 50, filter(null, true)).items())
                .extracting(FindingResponse::id).containsExactly(unassigned);
    }

    @Test
    void aFreeTextAssigneeIsRejected() {
        UUID finding = finding();
        assertThatThrownBy(() -> workflow.updateWorkflow(finding, new FindingWorkflowUpdateRequest(
                null, "alice@example.test", null, null, null, "admin")))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode().value()).isEqualTo(400));
    }

    // ----- helpers ------------------------------------------------------------------------------------------

    private static FindingsFilter filter(UUID assignee, Boolean unassignedOnly) {
        return new FindingsFilter(null, null, null, null, null, null, null, null, null, null, null, null,
                assignee, unassignedOnly, null, null, null, null, null);
    }

    private List<String> columns(String table) {
        return jdbc.queryForList("SELECT column_name FROM information_schema.columns WHERE table_schema = ? AND table_name = ?",
                String.class, tenant.getSchemaName(), table);
    }

    private UUID finding() {
        UUID asset = UUID.randomUUID();
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                asset, "host-" + asset, "host-" + asset);
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score,
                    status, finding_kind, asset_id, evidence, severity_override, reason_code)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CBOM_RULE', 5.0, 0.9, 'OPEN', 'CRYPTO', ?, '{}'::jsonb, 'HIGH', 'WEAK_KEY')""",
                id, tenant.getId(), "C-" + id.toString().substring(0, 8), asset);
        return id;
    }

    private UUID member(String displayName) {
        UUID user = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> {
            jdbc.update("""
                    INSERT INTO platform.app_users (id, external_subject, email, display_name, status, platform_owner, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'ACTIVE', false, now(), now())""", user, user.toString(), user + "@example.test", displayName);
            jdbc.update("""
                    INSERT INTO platform.tenant_memberships (id, tenant_id, user_id, role, status, created_at, updated_at)
                    VALUES (?, ?, ?, 'SECURITY_ANALYST', 'ACTIVE', now(), now())""", UUID.randomUUID(), tenant.getId(), user);
        });
        enter();
        return user;
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
