-- migration-guard: tenant-only
-- Remove what tenants still store for the 174 AI Grid rules that platform V41 and V42 deleted or renamed (the same
-- named list as tenant V102): their rule selections, parameters, scopes and per-resource overrides, and their stored
-- assessments. Nothing evaluates those rules again, so these rows only made deleted rules look configured or assessed.
-- An assessment that a finding still points to is kept, so a closed finding keeps its evidence. Selection history
-- (an audit record) is kept. Rows of live rules are not touched: every ID below is gone from the catalog.

CREATE TEMPORARY TABLE v103_deleted_rules ON COMMIT DROP AS
SELECT policy_id FROM (VALUES
    ('AGCF-AWS-001'), ('AGCF-AWS-002'), ('AGCF-AWS-003'), ('AGCF-AWS-004'), ('AGCF-AWS-005'),
    ('AGCF-AWS-006'), ('AGCF-AWS-007'), ('AGCF-AWS-008'), ('AGCF-AWS-009'), ('AGCF-AWS-010'),
    ('AGCF-AWS-011'), ('AGCF-AWS-012'), ('AGCF-AWS-013'), ('AGCF-AWS-014'), ('AGCF-AWS-015'),
    ('AGCF-AWS-016'), ('AGCF-AWS-017'), ('AGCF-AWS-018'), ('AGCF-AWS-019'), ('AGCF-AWS-020'),
    ('AGCF-AWS-021'), ('AGCF-AWS-022'), ('AGCF-AWS-023'), ('AGCF-AWS-024'), ('AGCF-AWS-025'),
    ('AGCF-AWS-026'), ('AGCF-AWS-027'), ('AGCF-AWS-028'), ('AGCF-AWS-029'), ('AGCF-AWS-030'),
    ('AGCF-AWS-031'), ('AGCF-AWS-032'), ('AGCF-AWS-033'), ('AGCF-AWS-034'), ('AGCF-AWS-035'),
    ('AGCF-AWS-036'), ('AGCF-AWS-037'), ('AGCF-AWS-038'), ('AGCF-AWS-039'), ('AGCF-AWS-040'),
    ('AGCF-AWS-041'), ('AGCF-AWS-042'), ('AGCF-AWS-043'), ('AGCF-AWS-044'), ('AGCF-AWS-045'),
    ('AGCF-AWS-046'), ('AGCF-AWS-047'), ('AGCF-AWS-048'), ('AGCF-AWS-049'), ('AGCF-AWS-050'),
    ('AGCF-AWS-051'), ('AGCF-AWS-052'), ('AGCF-AWS-053'), ('AGCF-AWS-054'), ('AGCF-AWS-055'),
    ('AGCF-AWS-056'), ('AGCF-AWS-057'), ('AGCF-AWS-058'), ('AGCF-AWS-059'), ('AGCF-AWS-060'),
    ('AGCF-AWS-061'), ('AGCF-AWS-062'), ('AGCF-AWS-063'), ('AGCF-AWS-064'), ('AGCF-AWS-065'),
    ('AGCF-AWS-066'), ('AGCF-AWS-067'), ('AGCF-AWS-068'), ('AGCF-AWS-069'), ('AGCF-AWS-070'),
    ('AGCF-AWS-071'), ('AGCF-AWS-072'), ('AGCF-AZR-001'), ('AGCF-AZR-002'), ('AGCF-AZR-003'),
    ('AGCF-AZR-004'), ('AGCF-AZR-005'), ('AGCF-AZR-006'), ('AGCF-AZR-007'), ('AGCF-AZR-008'),
    ('AGCF-AZR-009'), ('AGCF-AZR-010'), ('AGCF-AZR-011'), ('AGCF-AZR-012'), ('AGCF-AZR-013'),
    ('AGCF-AZR-014'), ('AGCF-AZR-015'), ('AGCF-AZR-016'), ('AGCF-AZR-017'), ('AGCF-AZR-018'),
    ('AGCF-AZR-019'), ('AGCF-AZR-020'), ('AGCF-AZR-021'), ('AGCF-AZR-022'), ('AGCF-AZR-023'),
    ('AGCF-AZR-024'), ('AGCF-AZR-025'), ('AGCF-AZR-026'), ('AGCF-AZR-027'), ('AGCF-AZR-028'),
    ('AGCF-AZR-029'), ('AGCF-AZR-030'), ('AGCF-AZR-031'), ('AGCF-AZR-032'), ('AGCF-AZR-033'),
    ('AGCF-AZR-034'), ('AGCF-AZR-035'), ('AGCF-AZR-036'), ('AGCF-AZR-037'), ('AGCF-AZR-038'),
    ('AGCF-AZR-039'), ('AGCF-AZR-040'), ('AGCF-AZR-041'), ('AGCF-AZR-042'), ('AGCF-AZR-043'),
    ('AGCF-AZR-044'), ('AGCF-AZR-045'), ('AGCF-AZR-046'), ('AGCF-AZR-047'), ('AGCF-AZR-048'),
    ('AGCF-AZR-049'), ('AGCF-AZR-050'), ('AGCF-AZR-051'), ('AGCF-AZR-052'), ('AGCF-AZR-053'),
    ('AGCF-AZR-054'), ('AGCF-AZR-055'), ('AGCF-AZR-056'), ('AGCF-AZR-057'), ('AGCF-AZR-058'),
    ('AGCF-AZR-059'), ('AGCF-AZR-060'), ('AGCF-AZR-061'), ('AGCF-AZR-062'), ('AGCF-AZR-063'),
    ('AGCF-AZR-064'), ('AGCF-AZR-065'), ('AGCF-AZR-066'), ('AGCF-AZR-067'), ('AGCF-AZR-068'),
    ('AGCF-AZR-069'), ('AGCF-AZR-070'), ('AGCF-AZR-071'), ('AGCF-AZR-072'), ('AGCF-AZR-073'),
    ('AGCF-AZR-074'), ('AGCF-AZR-075'), ('AGCF-XSP-007'), ('AGCF-XSP-008'), ('AGCF-XSP-009'),
    ('AGCF-XSP-010'), ('AGCF-XSP-011'), ('AGCF-XSP-012'), ('AWS_BEDROCK_AGENT_INACTIVE_OR_ROLE_MISSING'), ('AWS_BEDROCK_GUARDRAIL_NOT_ATTACHED'),
    ('AWS_BEDROCK_INVOCATION_LOGGING_DISABLED'), ('AWS_BEDROCK_PUBLIC_KB_S3'), ('AWS_BEDROCK_UNAUTH_LAMBDA_URL'), ('AWS_BEDROCK_WEAK_GUARDRAIL'), ('AWS_BEDROCK_WILDCARD_AGENT_ROLE'),
    ('AZURE_AI_CUSTOMER_MANAGED_KEY_MISSING'), ('AZURE_AI_DIAGNOSTIC_LOGGING_DISABLED'), ('AZURE_AI_LOCAL_AUTH_ENABLED'), ('AZURE_AI_PRIVATE_ENDPOINT_MISSING'), ('AZURE_AI_UNRESTRICTED_PUBLIC_ACCESS'),
    ('AZURE_BOT_PASSWORD_AUTH_WITHOUT_MANAGED_IDENTITY'), ('AZURE_FOUNDRY_AGENT_CODE_INTERPRETER_ENABLED'), ('AZURE_ML_ENDPOINT_LOCAL_AUTH_ENABLED'), ('AZURE_RAI_POLICY_NON_BLOCKING_FILTER'), ('AZURE_SEARCH_DATA_SOURCE_NON_IDENTITY_AUTH'),
    ('AZURE_SEARCH_LOCAL_ADMIN_AUTH_ENABLED'), ('MCP_PUBLIC_ENDPOINT_WITHOUT_CONFIGURED_AUTH'), ('MCP_TARGET_UNHEALTHY_OR_SYNC_UNSUCCESSFUL'), ('SENSITIVE_AI_DATA_SOURCE_WITH_PUBLIC_CONTENT_ACCESS')) v(policy_id);

DO $$
DECLARE live text;
BEGIN
    SELECT string_agg(r.policy_id, ', ' ORDER BY r.policy_id) INTO live
      FROM v103_deleted_rules r
     WHERE EXISTS (SELECT 1 FROM platform.ai_grid_policy_versions v WHERE v.policy_id = r.policy_id)
        OR EXISTS (SELECT 1 FROM platform.ai_grid_policy_distribution d WHERE d.policy_id = r.policy_id);
    IF live IS NOT NULL THEN
        RAISE EXCEPTION 'Tenant V103 removes only deleted AI Grid rules, but these are in the catalog: %', live;
    END IF;
END $$;

DELETE FROM ${tenantSchema}.ai_grid_policy_selections s USING v103_deleted_rules r WHERE s.policy_id = r.policy_id;
DELETE FROM ${tenantSchema}.ai_grid_policy_parameters p USING v103_deleted_rules r WHERE p.policy_id = r.policy_id;
DELETE FROM ${tenantSchema}.ai_grid_policy_scopes p USING v103_deleted_rules r WHERE p.policy_id = r.policy_id;
DELETE FROM ${tenantSchema}.ai_grid_policy_artifact_overrides o USING v103_deleted_rules r WHERE o.policy_id = r.policy_id;
DELETE FROM ${tenantSchema}.ai_grid_assessments a USING v103_deleted_rules r
 WHERE a.policy_id = r.policy_id
   AND NOT EXISTS (SELECT 1 FROM ${tenantSchema}.findings f WHERE f.assessment_id = a.id);
