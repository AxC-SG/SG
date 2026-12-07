-- migration-guard: platform-only
-- Withdraw AI Grid rules that can never be evaluated: 77 rules whose resource type no collector creates, six
-- attack-path rules with no correlation handler, AGCF-AWS-023/024 and AGCF-AZR-027/028, whose resource type name is
-- wrong, and two preview rules whose required fact nothing produces.
-- Package versions, approvals and tenant selections are kept, so a rule returns through normal distribution.
UPDATE platform.ai_grid_policy_distribution
   SET available = false,
       rollout_stage = 'PAUSED',
       canary_tenant_ids_json = '[]'::jsonb,
       pinned_version = NULL,
       updated_by = 'platform-v35-no-evidence',
       updated_at = now()
 WHERE policy_id IN (
        'AGCF-AWS-023', 'AGCF-AWS-024', 'AGCF-AWS-039', 'AGCF-AWS-040', 'AGCF-AWS-041', 'AGCF-AWS-042',
        'AGCF-AWS-043', 'AGCF-AWS-044', 'AGCF-AWS-045', 'AGCF-AWS-046', 'AGCF-AWS-047', 'AGCF-AWS-048',
        'AGCF-AWS-049', 'AGCF-AWS-050', 'AGCF-AWS-051', 'AGCF-AWS-052', 'AGCF-AWS-053', 'AGCF-AWS-054',
        'AGCF-AWS-055', 'AGCF-AWS-056', 'AGCF-AWS-057', 'AGCF-AWS-058', 'AGCF-AWS-059', 'AGCF-AWS-060',
        'AGCF-AWS-061', 'AGCF-AWS-062', 'AGCF-AWS-063', 'AGCF-AWS-064', 'AGCF-AWS-065', 'AGCF-AWS-066',
        'AGCF-AWS-067', 'AGCF-AWS-068', 'AGCF-AWS-069', 'AGCF-AWS-070', 'AGCF-AWS-071', 'AGCF-AWS-072',
        'AGCF-AZR-027', 'AGCF-AZR-028', 'AGCF-AZR-033', 'AGCF-AZR-034', 'AGCF-AZR-035', 'AGCF-AZR-036',
        'AGCF-AZR-037', 'AGCF-AZR-038', 'AGCF-AZR-039', 'AGCF-AZR-040', 'AGCF-AZR-041', 'AGCF-AZR-042',
        'AGCF-AZR-043', 'AGCF-AZR-044', 'AGCF-AZR-045', 'AGCF-AZR-046', 'AGCF-AZR-047', 'AGCF-AZR-048',
        'AGCF-AZR-049', 'AGCF-AZR-050', 'AGCF-AZR-051', 'AGCF-AZR-052', 'AGCF-AZR-053', 'AGCF-AZR-054',
        'AGCF-AZR-055', 'AGCF-AZR-056', 'AGCF-AZR-057', 'AGCF-AZR-058', 'AGCF-AZR-059', 'AGCF-AZR-060',
        'AGCF-AZR-061', 'AGCF-AZR-062', 'AGCF-AZR-063', 'AGCF-AZR-064', 'AGCF-AZR-065', 'AGCF-AZR-066',
        'AGCF-AZR-067', 'AGCF-AZR-068', 'AGCF-AZR-069', 'AGCF-AZR-070', 'AGCF-AZR-071', 'AGCF-AZR-072',
        'AGCF-AZR-073', 'AGCF-AZR-074', 'AGCF-AZR-075', 'AGCF-XSP-007', 'AGCF-XSP-008', 'AGCF-XSP-009',
        'AGCF-XSP-010', 'AGCF-XSP-011', 'AGCF-XSP-012',
        'AZURE_SEARCH_DATA_SOURCE_NON_IDENTITY_AUTH',
        'SENSITIVE_AI_DATA_SOURCE_WITH_PUBLIC_CONTENT_ACCESS'
 );
