package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.EcosystemMatchRateResponse;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * #183 follow-up: the package advisory match rate per ecosystem counts identified components (package URL and
 * version), advisory package matches, applicable matches, components with findings, findings and false positives,
 * summed over active tenants.
 */
@PostgresIntegrationTest
class EcosystemMatchRatePostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("ecosystem_match_rate");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private EcosystemMatchRateService matchRates;
    @Autowired private JdbcTemplate jdbc;

    private Tenant tenant;
    private UUID asset;
    private UUID upload;

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void countsMatchesApplicabilityFindingsAndFalsePositivesPerEcosystem() {
        String slug = "match-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        enter();
        asset = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) "
                + "VALUES (?, 'MEDIUM', now(), ?, ?, 'ACTIVE', 'APPLICATION')", asset, "app-" + asset, "app-" + asset);
        upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, original_filename, status, uploaded_at) "
                + "VALUES (?, ?, 'CYCLONEDX', 'bom.json', 'SUCCESS', now())", upload, asset);

        UUID vulnA = vulnerability();
        UUID vulnB = vulnerability();
        // PyPI: four identified components.
        UUID applicableWithFinding = component("PyPI", "litellm", "1.40.0");
        UUID applicableFalsePositive = component("pypi", "langchain", "0.1.0");
        UUID notApplicable = component("pypi", "requests", "2.31.0");
        component("pypi", "numpy", "1.26.0");                       // never met an advisory target
        component("pypi", "unversioned", null);                      // not identified: no version
        state(applicableWithFinding, vulnA, "APPLICABLE", "advisory-pkg-indexed-exact+version");
        state(applicableWithFinding, vulnB, "NOT_APPLICABLE", "advisory-pkg-indexed-exact");
        state(applicableFalsePositive, vulnA, "APPLICABLE", "advisory-pkg-indexed-exact+version");
        state(notApplicable, vulnA, "NOT_APPLICABLE", "advisory-pkg-indexed-exact");
        finding(applicableWithFinding, vulnA, "OPEN", null, null);
        finding(applicableFalsePositive, vulnA, "SUPPRESSED", null, "FALSE_POSITIVE");
        // npm: a CPE match does not count as an advisory package match.
        UUID cpeOnly = component("npm", "lodash", "4.17.20");
        state(cpeOnly, vulnA, "APPLICABLE", "cpe-exact");
        finding(cpeOnly, vulnB, "RESOLVED", "MANUAL_FALSE_POSITIVE", null);

        TenantContext.clear();
        EcosystemMatchRateResponse response = matchRates.measure();

        assertThat(response.tenantsFailed()).isZero();
        assertThat(response.tenantsMeasured()).isGreaterThanOrEqualTo(1);
        EcosystemMatchRateResponse.Ecosystem pypi = row(response, "pypi");
        assertThat(pypi.identifiedComponents()).isEqualTo(4);
        assertThat(pypi.matchedComponents()).isEqualTo(3);
        assertThat(pypi.applicableComponents()).isEqualTo(2);
        assertThat(pypi.componentsWithFindings()).isEqualTo(2);
        assertThat(pypi.findings()).isEqualTo(2);
        assertThat(pypi.falsePositiveFindings()).isEqualTo(1);
        assertThat(pypi.matchRatePercent()).isEqualTo(75.0);
        assertThat(pypi.falsePositiveRatePercent()).isEqualTo(50.0);
        EcosystemMatchRateResponse.Ecosystem npm = row(response, "npm");
        assertThat(npm.identifiedComponents()).isEqualTo(1);
        assertThat(npm.matchedComponents()).isZero();
        assertThat(npm.findings()).as("the npm finding is not on an advisory package match").isZero();
        assertThat(response.ecosystems().get(0).ecosystem()).as("largest ecosystem first").isEqualTo("pypi");
    }

    private EcosystemMatchRateResponse.Ecosystem row(EcosystemMatchRateResponse response, String ecosystem) {
        return response.ecosystems().stream().filter(row -> row.ecosystem().equals(ecosystem)).findFirst().orElseThrow();
    }

    private UUID vulnerability() {
        UUID id = UUID.randomUUID();
        String externalId = "GHSA-" + id.toString().substring(0, 4) + "-" + id.toString().substring(4, 8) + "-test";
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'GHSA', 'Match rate fixture', 'HIGH', false, now(), now())""", id, externalId));
        enter();
        return id;
    }

    private UUID component(String ecosystem, String name, String version) {
        UUID id = UUID.randomUUID();
        String purl = "pkg:" + ecosystem.toLowerCase() + "/" + name + (version == null ? "" : "@" + version);
        jdbc.update("""
                INSERT INTO inventory_components (id, component_status, ecosystem, ingested_at, last_observed_at,
                    package_name, purl, version, asset_id, sbom_upload_id)
                VALUES (?, 'ACTIVE', ?, now(), now(), ?, ?, ?, ?, ?)""", id, ecosystem, name, purl, version, asset, upload);
        return id;
    }

    private void state(UUID component, UUID vulnerability, String applicability, String matchedBy) {
        jdbc.update("""
                INSERT INTO component_vulnerability_states (id, applicability_state, created_at, eligible_for_finding,
                    impact_state, last_evaluated_at, matched_by, state_changed_at, updated_at, component_id, vulnerability_id)
                VALUES (gen_random_uuid(), ?, now(), true, 'UNKNOWN', now(), ?, now(), now(), ?, ?)""",
                applicability, matchedBy, component, vulnerability);
    }

    private void finding(UUID component, UUID vulnerability, String status, String closedReason, String exceptionType) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by,
                    risk_score, confidence_score, status, finding_kind, vulnerability_id, asset_id, component_id,
                    first_observed_at, closed_reason, exception_type)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'advisory-pkg-indexed-exact', 0, 0.6, ?, 'VULNERABILITY', ?, ?, ?,
                    now(), ?, ?)""", id, tenant.getId(), "M-" + id.toString().substring(0, 8), status, vulnerability, asset,
                component, closedReason, exceptionType);
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
