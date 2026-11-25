-- migration-guard: tenant-only
-- Ownership has one model, so a member's owner at add is OWNED, UNOWNED or CONFLICT, or not recorded (NULL).
-- Members recorded as LEGACY_PENDING_MIGRATION had no owner read at add; they become not recorded.
UPDATE ${tenantSchema}.campaign_findings SET ownership_status_at_add = NULL
 WHERE ownership_status_at_add = 'LEGACY_PENDING_MIGRATION';
ALTER TABLE ${tenantSchema}.campaign_findings DROP CONSTRAINT IF EXISTS campaign_findings_ownership_status_at_add_check;
ALTER TABLE ${tenantSchema}.campaign_findings
    ADD CONSTRAINT campaign_findings_ownership_status_at_add_check
        CHECK (ownership_status_at_add IN ('OWNED','UNOWNED','CONFLICT'));
