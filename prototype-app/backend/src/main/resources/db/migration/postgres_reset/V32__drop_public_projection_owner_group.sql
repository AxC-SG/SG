-- migration-guard: platform-only
-- public.finding_list_projection is a leftover of the pre-tenant layout; no code reads it (the projection is per tenant).
-- Tenant V92 removed findings.owner_group and the tenant projection column; this drops the same leftover column here.
DROP INDEX IF EXISTS public.idx_finding_list_projection_owner_status;
ALTER TABLE IF EXISTS public.finding_list_projection DROP COLUMN IF EXISTS owner_group;
