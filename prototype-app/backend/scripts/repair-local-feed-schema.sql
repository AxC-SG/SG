-- Targeted, non-destructive repair for an existing local development database.
-- Run as its schema owner: psql -v ON_ERROR_STOP=1 -d vulnwatch -f this-file.sql
-- Fresh instances continue to use the normal packaged schema definitions.
BEGIN;
SELECT pg_advisory_xact_lock(741926590);

-- migration-guard: platform-only
CREATE TABLE IF NOT EXISTS platform.nvd_run_plans (
    run_id uuid PRIMARY KEY REFERENCES platform.sync_runs(id) ON DELETE CASCADE,
    start_at timestamptz,
    end_at timestamptz,
    filters jsonb NOT NULL,
    CHECK ((start_at IS NULL AND end_at IS NULL) OR (start_at IS NOT NULL AND end_at IS NOT NULL AND start_at < end_at))
);

CREATE TABLE IF NOT EXISTS platform.nvd_page_checkpoints (
    run_id uuid NOT NULL REFERENCES platform.nvd_run_plans(run_id) ON DELETE CASCADE,
    window_key text NOT NULL,
    start_index integer NOT NULL CHECK (start_index >= 0),
    next_index integer NOT NULL CHECK (next_index > start_index),
    fetched integer NOT NULL CHECK (fetched >= 0),
    inserted integer NOT NULL CHECK (inserted >= 0),
    updated integer NOT NULL CHECK (updated >= 0),
    reported_total integer NOT NULL CHECK (reported_total >= 0),
    finished boolean NOT NULL,
    observed_ids varchar(32)[] NOT NULL CHECK (cardinality(observed_ids) <= 2000),
    PRIMARY KEY (run_id, window_key, start_index)
);

-- migration-guard: platform-only
CREATE TABLE IF NOT EXISTS platform.feed_run_checkpoints (
    run_id uuid PRIMARY KEY REFERENCES platform.sync_runs(id) ON DELETE CASCADE,
    source text NOT NULL,
    scope jsonb NOT NULL,
    next_batch integer NOT NULL DEFAULT 0 CHECK (next_batch >= 0),
    cursor_value text,
    reported_total integer CHECK (reported_total >= 0),
    fetched integer NOT NULL DEFAULT 0 CHECK (fetched >= 0),
    inserted integer NOT NULL DEFAULT 0 CHECK (inserted >= 0),
    updated integer NOT NULL DEFAULT 0 CHECK (updated >= 0),
    failed integer NOT NULL DEFAULT 0 CHECK (failed >= 0),
    finished boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS platform.feed_run_checkpoint_keys (
    run_id uuid NOT NULL REFERENCES platform.feed_run_checkpoints(run_id) ON DELETE CASCADE,
    key_kind text NOT NULL CHECK (key_kind IN ('RECORD', 'CURSOR')),
    key_value text NOT NULL CHECK (octet_length(key_value) BETWEEN 1 AND 2048),
    PRIMARY KEY (run_id, key_kind, key_value)
);

DO $repair$
DECLARE tenant_schema text;
BEGIN
 FOR tenant_schema IN SELECT DISTINCT t.schema_name FROM platform.tenants t
  JOIN pg_namespace n ON n.nspname=t.schema_name
 LOOP
  EXECUTE format('ALTER TABLE %I.software_instances ADD COLUMN IF NOT EXISTS latest_supported_version varchar(255)',tenant_schema);
  EXECUTE format('ALTER TABLE %I.inventory_components ADD COLUMN IF NOT EXISTS latest_supported_version varchar(255)',tenant_schema);
 END LOOP;
END $repair$;
COMMIT;
