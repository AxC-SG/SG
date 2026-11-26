-- migration-guard: tenant-only
-- One assignee model: a finding's assignee and an investigation's lead are workspace members
-- (findings.assignee_principal_id, investigations.lead_principal_id, investigation_runbook.lead_principal_id).
-- The free-text findings.assigned_to, investigations.assigned_to and investigation_runbook.lead_analyst have no reader
-- or writer left. The findings list projection carries the assignee principal instead of the free text, copied from
-- findings before that column goes. Forward-only and irreversible; tenant data is disposable test data.
ALTER TABLE ${tenantSchema}.finding_list_projection ADD COLUMN IF NOT EXISTS assignee_principal_id uuid;
UPDATE ${tenantSchema}.finding_list_projection projection
   SET assignee_principal_id = finding.assignee_principal_id
  FROM ${tenantSchema}.findings finding
 WHERE finding.id = projection.finding_id;
DROP INDEX IF EXISTS ${tenantSchema}.idx_finding_list_projection_assigned_status;
ALTER TABLE ${tenantSchema}.finding_list_projection DROP COLUMN IF EXISTS assigned_to;
CREATE INDEX IF NOT EXISTS idx_finding_list_projection_assignee_status
    ON ${tenantSchema}.finding_list_projection USING btree (assignee_principal_id, status);
ALTER TABLE ${tenantSchema}.findings DROP COLUMN IF EXISTS assigned_to;
ALTER TABLE ${tenantSchema}.investigations DROP COLUMN IF EXISTS assigned_to;
ALTER TABLE ${tenantSchema}.investigation_runbook DROP COLUMN IF EXISTS lead_analyst;
