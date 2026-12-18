-- migration-guard: tenant-only
-- Owner-team email when a malicious-package finding is created (AI vulnerability scope plan, follow-up of PR #183).
-- One row per new finding whose vulnerability is an OSV MAL- advisory, queued by a trigger so every creation path is
-- covered. MaliciousOwnerNotificationService resolves the owner team and its notification address when it sends
-- (ownership is linked by the maintenance job after creation), sends through Resend and records the outcome on the
-- finding. Existing findings are not backfilled: the notice is for new findings only.

CREATE TABLE ${tenantSchema}.finding_owner_notification (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    finding_id uuid NOT NULL REFERENCES ${tenantSchema}.findings(id) ON DELETE CASCADE,
    kind varchar(32) NOT NULL,
    -- PENDING (waiting or retrying), PROCESSING (leased), SENT, NOT_SENT (terminal, see outcome_reason),
    -- FAILED (the provider refused it) or UNKNOWN (no answer after the retry budget).
    status varchar(16) NOT NULL DEFAULT 'PENDING',
    outcome_reason varchar(40),
    owner_team_id uuid,
    attempt_count integer NOT NULL DEFAULT 0,
    visible_at timestamptz NOT NULL DEFAULT now(),
    claim_token uuid,
    lease_expires_at timestamptz,
    provider_message_id varchar(255),
    last_error_code varchar(80),
    created_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    CONSTRAINT finding_owner_notification_kind_check CHECK (kind IN ('MALICIOUS_PACKAGE')),
    CONSTRAINT finding_owner_notification_status_check
        CHECK (status IN ('PENDING', 'PROCESSING', 'SENT', 'NOT_SENT', 'FAILED', 'UNKNOWN')),
    CONSTRAINT finding_owner_notification_once UNIQUE (finding_id, kind)
);

CREATE INDEX finding_owner_notification_due_idx
    ON ${tenantSchema}.finding_owner_notification (visible_at, id)
 WHERE status IN ('PENDING', 'PROCESSING');

ALTER TABLE ${tenantSchema}.finding_owner_notification ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.finding_owner_notification FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.finding_owner_notification
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

-- Queues the owner notification for a new finding on a malicious advisory (canonical ID with the MAL- prefix).
CREATE FUNCTION ${tenantSchema}.queue_malicious_owner_notification() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM platform.vulnerabilities v
                WHERE v.id = NEW.vulnerability_id AND upper(v.external_id) LIKE 'MAL-%') THEN
        INSERT INTO ${tenantSchema}.finding_owner_notification (tenant_id, finding_id, kind)
        VALUES (NEW.tenant_id, NEW.id, 'MALICIOUS_PACKAGE')
        ON CONFLICT (finding_id, kind) DO NOTHING;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER queue_malicious_owner_notification
    AFTER INSERT ON ${tenantSchema}.findings
    FOR EACH ROW WHEN (NEW.vulnerability_id IS NOT NULL)
    EXECUTE FUNCTION ${tenantSchema}.queue_malicious_owner_notification();
