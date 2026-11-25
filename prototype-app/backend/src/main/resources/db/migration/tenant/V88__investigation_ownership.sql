-- migration-guard: tenant-only
-- Ownership Release 3 C1: an investigation names a lead principal (platform.app_users) and a coordinating team. The team
-- is a coordination label only; it never creates ownership. Existing assigned_to / lead_analyst values stay as
-- read-only history text (no backfill). investigation_action_evidence records what an investigation action covered (C3).
ALTER TABLE ${tenantSchema}.investigations
    ADD COLUMN lead_principal_id uuid,
    ADD COLUMN coordinating_team_id uuid,
    ADD CONSTRAINT investigations_lead_principal_fk FOREIGN KEY (lead_principal_id) REFERENCES platform.app_users (id),
    ADD CONSTRAINT investigations_coordinating_team_fk FOREIGN KEY (tenant_id, coordinating_team_id)
        REFERENCES ${tenantSchema}.team (tenant_id, id),
    ADD CONSTRAINT investigations_tenant_key UNIQUE (tenant_id, id);
CREATE INDEX investigations_lead_principal_idx ON ${tenantSchema}.investigations (lead_principal_id)
    WHERE lead_principal_id IS NOT NULL;

ALTER TABLE ${tenantSchema}.investigation_runbook
    ADD COLUMN lead_principal_id uuid,
    ADD CONSTRAINT investigation_runbook_lead_principal_fk FOREIGN KEY (lead_principal_id) REFERENCES platform.app_users (id);

-- Append-only. Carries references, counts and a payload hash only; never recipient addresses or free text.
CREATE TABLE ${tenantSchema}.investigation_action_evidence (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    id uuid NOT NULL,
    investigation_id bigint NOT NULL,
    cve_external_id varchar(50) NOT NULL,
    action_type varchar(24) NOT NULL,
    team_id uuid,
    assignment_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
    finding_count integer NOT NULL DEFAULT 0,
    payload_hash text NOT NULL,
    actor varchar(255) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT investigation_action_evidence_tenant_key UNIQUE (tenant_id, id),
    CONSTRAINT investigation_action_evidence_type_check
        CHECK (action_type IN ('NOTIFY_EXPORT','CAMPAIGN_LAUNCH','TICKET_BATCH','EXCEPTION')),
    CONSTRAINT investigation_action_evidence_count_check CHECK (finding_count >= 0),
    CONSTRAINT investigation_action_evidence_investigation_fk FOREIGN KEY (tenant_id, investigation_id)
        REFERENCES ${tenantSchema}.investigations (tenant_id, id),
    CONSTRAINT investigation_action_evidence_team_fk FOREIGN KEY (tenant_id, team_id)
        REFERENCES ${tenantSchema}.team (tenant_id, id)
);
CREATE INDEX investigation_action_evidence_inv_idx
    ON ${tenantSchema}.investigation_action_evidence (investigation_id, created_at DESC);

CREATE FUNCTION ${tenantSchema}.investigation_action_evidence_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'investigation_action_evidence is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER investigation_action_evidence_append_only BEFORE UPDATE OR DELETE ON ${tenantSchema}.investigation_action_evidence
    FOR EACH ROW EXECUTE FUNCTION ${tenantSchema}.investigation_action_evidence_append_only();

ALTER TABLE ${tenantSchema}.investigation_action_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.investigation_action_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.investigation_action_evidence
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);
