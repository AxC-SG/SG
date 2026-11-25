-- migration-guard: tenant-only
-- Ownership Release 3 F7 (STRIDE finding 1): a person is linked to at most one identity per source. A provider such as
-- Okta may give two of its users the same email; DirectoryService refuses the second link (AMBIGUOUS,
-- EMAIL_SHARED_IN_SOURCE) and this index is the database backstop for every writer, including an admin resolve.
-- Additive only; tenant data is disposable test data, so no existing rows are repaired here.
CREATE UNIQUE INDEX external_identity_one_link_per_source_key
    ON ${tenantSchema}.external_identity (tenant_id, source_id, user_id)
    WHERE user_id IS NOT NULL;
