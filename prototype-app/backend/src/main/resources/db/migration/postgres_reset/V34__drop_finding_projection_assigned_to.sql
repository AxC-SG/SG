-- migration-guard: platform-only
-- public.finding_list_projection is a leftover of the pre-tenant layout; no code reads it (the projection is per tenant).
-- Tenant V96 replaced the free-text assigned_to with the assignee principal; this drops the same leftover column here.
DROP INDEX IF EXISTS public.idx_finding_list_projection_assigned_status;
ALTER TABLE IF EXISTS public.finding_list_projection DROP COLUMN IF EXISTS assigned_to;
