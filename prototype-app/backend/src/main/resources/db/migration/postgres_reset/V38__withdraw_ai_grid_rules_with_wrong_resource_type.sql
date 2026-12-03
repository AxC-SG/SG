-- migration-guard: platform-only
-- Withdraw ten AI Grid rules whose resource type never matches what the collector creates, so they find nothing.
-- Versions, approvals and tenant selections are kept. Corrected versions are available for preview only.
UPDATE platform.ai_grid_policy_distribution
   SET available = false,
       rollout_stage = 'PAUSED',
       canary_tenant_ids_json = '[]'::jsonb,
       pinned_version = NULL,
       updated_by = 'platform-v38-wrong-resource-type',
       updated_at = now()
 WHERE pinned_version = '1.0.0'
   AND policy_id IN ('AGCF-AWS-005', 'AGCF-AWS-006', 'AGCF-AWS-008', 'AGCF-AWS-009', 'AGCF-AWS-013',
                     'AGCF-AWS-021', 'AGCF-AWS-022', 'AGCF-AWS-034', 'AGCF-AWS-035', 'AGCF-AWS-037');
