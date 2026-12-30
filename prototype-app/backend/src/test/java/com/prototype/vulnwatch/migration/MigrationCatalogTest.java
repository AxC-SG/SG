package com.prototype.vulnwatch.migration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class MigrationCatalogTest {

    private static final Path MIGRATION_DIR = Path.of("src/main/resources/db/migration/postgres_reset");
    private static final Path TENANT_MIGRATION_DIR = Path.of("src/main/resources/db/migration/tenant");
    private static final Pattern VERSION_PATTERN = Pattern.compile("^V(\\d+)__.+\\.sql$");

    @Test
    void packagedCatalogResolvesPlatformAndTenantTargetsIndependently() {
        PackagedMigrationCatalog.Targets targets = PackagedMigrationCatalog.resolve();

        assertEquals(62, targets.platformTarget());
        assertEquals(121, targets.tenantTarget());
    }

    // The configured range is intersected with the binary's own, so a stale configured bound
    // leaves no supported version and every tenant-scoped job refuses to run (lab, 2026-11-15:
    // "supported range V23..V20" after the V21-V23 migrations). Move these with the tenant head.
    @Test
    void configuredTenantSchemaRangeMatchesTheBinary() throws IOException {
        int target = PackagedMigrationCatalog.resolve().tenantTarget();
        assertEquals(target, com.prototype.vulnwatch.service.TenantSchemaCompatibility.REQUIRED_MINIMUM);
        assertEquals(target, com.prototype.vulnwatch.service.TenantSchemaCompatibility.SUPPORTED_MAXIMUM);

        String base = Files.readString(Path.of("src/main/resources/application.yml"));
        assertEquals(List.of(String.valueOf(target)), configured(base, "minimum-compatible-schema-version: \\$\\{APP_MINIMUM_TENANT_SCHEMA_VERSION:(\\d+)}"));
        assertEquals(List.of(String.valueOf(target)), configured(base, "maximum-compatible-schema-version: \\$\\{APP_MAXIMUM_TENANT_SCHEMA_VERSION:(\\d+)}"));

        String prod = Files.readString(Path.of("src/main/resources/application-prod.yml"));
        for (String bound : configured(prod, "(?:minimum|maximum)-compatible-schema-version: (\\d+)")) {
            assertEquals(String.valueOf(target), bound, "application-prod.yml tenant schema bound");
        }
    }

    private static List<String> configured(String yaml, String regex) {
        List<String> values = new ArrayList<>();
        Matcher matcher = Pattern.compile(regex).matcher(yaml);
        while (matcher.find()) {
            values.add(matcher.group(1));
        }
        return values;
    }

    @Test
    void migrationsHaveUniqueVersionsMeaningfulSqlAndNoUnexpectedDuplicateBodies() throws IOException {
        List<MigrationFile> migrations = Files.list(MIGRATION_DIR)
                .filter(path -> path.getFileName().toString().endsWith(".sql"))
                .map(MigrationCatalogTest::toMigrationFile)
                .sorted(Comparator.comparing(MigrationFile::version))
                .toList();

        Map<String, List<String>> filesByVersion = new LinkedHashMap<>();
        Map<String, List<String>> filesByNormalizedSql = new LinkedHashMap<>();
        List<String> unexpectedCommentOnly = new ArrayList<>();

        for (MigrationFile migration : migrations) {
            filesByVersion.computeIfAbsent(migration.version(), ignored -> new ArrayList<>())
                    .add(migration.fileName());

            if (migration.normalizedSql().isBlank()) {
                unexpectedCommentOnly.add(migration.fileName());
                continue;
            }

            filesByNormalizedSql.computeIfAbsent(migration.normalizedSql(), ignored -> new ArrayList<>())
                    .add(migration.version());
        }

        List<String> duplicateVersions = filesByVersion.entrySet().stream()
                .filter(entry -> entry.getValue().size() > 1)
                .map(entry -> entry.getKey() + " -> " + entry.getValue())
                .toList();
        assertTrue(duplicateVersions.isEmpty(), "Duplicate Flyway versions found: " + duplicateVersions);

        assertTrue(
                unexpectedCommentOnly.isEmpty(),
                "Comment-only or whitespace-only migrations found: " + unexpectedCommentOnly
        );

        List<String> unexpectedDuplicateBodies = new ArrayList<>();
        for (List<String> versions : filesByNormalizedSql.values()) {
            if (versions.size() <= 1) {
                continue;
            }
            Set<String> duplicateSet = Set.copyOf(versions);
            unexpectedDuplicateBodies.add(duplicateSet.toString());
        }

        assertTrue(
                unexpectedDuplicateBodies.isEmpty(),
                "Unexpected duplicate migration bodies found: " + unexpectedDuplicateBodies
        );
        assertTrue(!migrations.isEmpty(), "Expected at least one migration in the reset catalog.");
        assertCatalogIsValid(TENANT_MIGRATION_DIR);
    }

    @Test
    void developmentCatalogsPreserveV1AndIncludeForwardTenantMigrations() throws IOException {
        try (var platform = Files.list(MIGRATION_DIR); var tenant = Files.list(TENANT_MIGRATION_DIR)) {
            assertEquals(List.of("V10__cbom_rule_rollout_leases.sql", "V11__managed_browser_sessions.sql", "V12__managed_invitation_attempts.sql", "V13__managed_operator_enrollment.sql", "V14__standard_enrollment_policy.sql", "V15__connector_schedule_progress.sql", "V16__tenant_data_keys_and_ownership_authority.sql", "V17__tenant_catalog_build_queue.sql", "V18__feed_coverage_observations.sql", "V19__observation_cvss_version.sql", "V1__platform_schema.sql", "V20__nvd_observed_interval_ids.sql", "V21__nvd_interval_manifest_marker.sql", "V22__candidate_canonical_pagination_index.sql", "V23__publication_progress.sql", "V24__intelligence_import_profiles.sql", "V25__isolated_catalog_versions.sql", "V26__intelligence_import_profile_schedules.sql", "V27__projection_candidate_builder.sql", "V28__intelligence_release_routes.sql", "V29__nvd_page_checkpoints.sql", "V2__invitation_token_hashes.sql", "V30__coordinate_release_routes.sql", "V31__feed_run_checkpoints.sql", "V32__drop_public_projection_owner_group.sql", "V33__drop_ownership_domain_authority.sql", "V34__drop_finding_projection_assigned_to.sql", "V35__withdraw_ai_grid_rules_without_evidence.sql", "V36__ai_grid_rule_previews.sql", "V37__ai_grid_proven_rule_versions.sql", "V38__withdraw_ai_grid_rules_with_wrong_resource_type.sql", "V39__framework_registry_filter.sql", "V3__durable_work_and_delivery.sql", "V40__correct_ai_grid_rules.sql", "V41__clean_up_ai_grid_rules.sql", "V42__clean_up_paused_ai_grid_rules.sql", "V43__ai_grid_hardening_checks.sql", "V44__ai_grid_control_text.sql", "V45__tenant_targeted_publication_progress.sql", "V46__feed_candidate_lookup_indexes.sql", "V47__feed_document_recovery_markers.sql", "V48__osv_checkpoint_verification_index.sql", "V49__invalid_observation_review_index.sql", "V4__feed_continuity_watermarks.sql", "V50__candidate_evidence_references.sql", "V51__preserve_full_intelligence_source_fields.sql", "V52__crypto_library_catalog_and_pqc_profiles.sql", "V53__ai_grid_agentcore_coverage.sql", "V54__sbom_crypto_library_catalog_coverage.sql", "V55__crypto_library_catalog_unassessed_libraries.sql", "V56__crypto_library_catalog_ssh_and_encryption_libraries.sql", "V57__simple_ai_policy_flow.sql", "V58__crypto_library_function_support.sql", "V59__cbom_policy_shipping.sql", "V5__scheduled_sync_occurrences.sql", "V60__ai_policy_pause_reason.sql", "V61__sagemaker_domain_network_access_fact.sql", "V62__search_database_private_link_fact.sql", "V6__rollout_assessment_waiting.sql", "V7__reserved_internal_tenant_and_setup_delivery.sql", "V8__reviewed_intelligence_publication.sql", "V9__bom_ingest_api_keys.sql"), platform
                    .filter(path -> path.toString().endsWith(".sql"))
                    .map(path -> path.getFileName().toString()).sorted().toList());
            assertEquals(List.of("V100__finding_risk_reasons.sql", "V101__malicious_owner_notification.sql", "V102__close_findings_of_retired_ai_grid_rules.sql", "V103__remove_rows_of_deleted_ai_grid_rules.sql", "V104__bom_evaluation_jobs.sql", "V105__bom_evaluation_result_counts.sql", "V106__application_component_findings.sql", "V107__finding_automation.sql", "V108__finding_automation_inventory_scope.sql", "V109__finding_automation_incidents.sql", "V10__crypto_finding_kind.sql", "V110__cbom_spec_fields.sql", "V111__cbom_pqc_policy.sql", "V112__cbom_application_readiness.sql", "V113__cbom_component_declared_properties.sql", "V114__crypto_library_override_versions.sql", "V115__cbom_insufficient_evidence_state.sql", "V116__cbom_source_locations.sql", "V117__cbom_classically_weak_readiness.sql", "V118__tenant_ai_policy_switch.sql", "V119__crypto_library_override_evidence.sql", "V11__finding_suppression_requests.sql", "V120__cbom_protocol_details.sql", "V121__cbom_policy_shipping.sql", "V12__cbom_assessment_foundation.sql", "V13__canonical_finding_verification.sql", "V14__cbom_relationships.sql", "V15__cbom_rule_package_lifecycle.sql", "V16__cbom_visibility_and_reports.sql", "V17__crypto_remediation_operations.sql", "V18__cbom_contradiction_review.sql", "V19__cbom_ci_gates.sql", "V1__tenant_schema.sql", "V20__durable_bom_uploads.sql", "V21__identity_and_teams.sql", "V22__ownership_core.sql", "V23__ownership_projection_columns.sql", "V24__ownership_release_2_schema.sql", "V25__cloud_tags_text.sql", "V26__campaign_ledger.sql", "V27__campaign_software_scope.sql", "V28__tenant_intelligence_catalog_policy_versions.sql", "V29__catalog_override_history.sql", "V2__ai_bom_correlation_evidence.sql", "V30__catalog_shadow_builds.sql", "V3__credential_and_invitation_boundaries.sql", "V4__owned_durable_work.sql", "V5__bounded_retention_progress.sql", "V6__intelligence_revision_and_finding_eligibility.sql", "V72__repair_skipped_tenant_contracts.sql", "V73__repair_ai_security_digest_contract.sql", "V74__repair_ai_security_digest_constraints.sql", "V75__repair_agent_deployment_settings.sql", "V76__eol_latest_supported_version.sql", "V77__incremental_inventory_correlation.sql", "V78__inventory_rollup_queue.sql", "V79__sccm_inventory_capture.sql", "V7__ticketing_framework.sql", "V80__inventory_capture_cursor_and_component_lookup.sql", "V81__ownership_only_component_updates.sql", "V82__finding_exception_model.sql", "V83__finding_exception_policy.sql", "V84__finding_suppression_request_optional_expiry.sql", "V85__finding_compensating_control.sql", "V86__campaign_exception_lifecycle.sql", "V87__finding_suppression_request_optional_control.sql", "V88__investigation_ownership.sql", "V89__ai_ownership_subjects.sql", "V8__gcp_cloud_discovery.sql", "V90__external_identity_one_link_per_source.sql", "V91__drop_ownership_rules.sql", "V92__drop_finding_owner_group.sql", "V93__campaign_owner_at_add_without_pending_migration.sql", "V94__drop_ai_grid_legacy_owner_storage.sql", "V95__inventory_revision_once_per_transaction.sql", "V96__assignee_and_lead_principal_only.sql", "V97__ai_grid_preview_results.sql", "V98__asset_linking_layer.sql", "V99__asset_linking_phases_3_to_7.sql", "V9__fix_intelligence_and_patch_management.sql"), tenant
                    .filter(path -> path.toString().endsWith(".sql"))
                    .map(path -> path.getFileName().toString()).sorted().toList());
        }
        String tenant = Files.readString(TENANT_MIGRATION_DIR.resolve("V1__tenant_schema.sql"));
        assertTrue(tenant.contains("${tenantSchema}"));
        assertTrue(tenant.contains("${tenantId}"));
        assertTrue(!tenant.contains("tenant_default"));
        assertTrue(!tenant.contains("e5fe0d29-1d64-4175-8ce6-c34f42b214cc"));
    }

    private static void assertCatalogIsValid(Path directory) throws IOException {
        List<MigrationFile> migrations = Files.list(directory)
                .filter(path -> path.getFileName().toString().endsWith(".sql"))
                .map(MigrationCatalogTest::toMigrationFile)
                .toList();
        assertTrue(!migrations.isEmpty(), "Expected at least one tenant migration.");
        assertTrue(migrations.stream().map(MigrationFile::version).distinct().count() == migrations.size(),
                "Duplicate tenant migration versions found.");
        assertTrue(migrations.stream().allMatch(migration -> !migration.normalizedSql().isBlank()),
                "Tenant migrations must contain substantive SQL.");
    }

    private static MigrationFile toMigrationFile(Path path) {
        String fileName = path.getFileName().toString();
        Matcher matcher = VERSION_PATTERN.matcher(fileName);
        if (!matcher.matches()) {
            fail("Unexpected migration filename: " + fileName);
        }
        try {
            String sql = Files.readString(path, StandardCharsets.UTF_8);
            return new MigrationFile(matcher.group(1), fileName, normalizeSql(sql));
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to read migration " + fileName, exception);
        }
    }

    private static String normalizeSql(String sql) {
        String withoutBlockComments = sql.replaceAll("(?s)/\\*.*?\\*/", " ");
        String withoutLineComments = withoutBlockComments.replaceAll("(?m)--.*$", " ");
        return withoutLineComments
                .replaceAll("\\s+", " ")
                .trim();
    }

    private record MigrationFile(String version, String fileName, String normalizedSql) {
    }
}
