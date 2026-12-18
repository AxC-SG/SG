-- migration-guard: platform-only
ALTER TABLE platform.feed_run_checkpoint_keys
    DROP CONSTRAINT IF EXISTS feed_run_checkpoint_keys_key_kind_check;
ALTER TABLE platform.feed_run_checkpoint_keys
    ADD CONSTRAINT feed_run_checkpoint_keys_key_kind_check
    CHECK (key_kind IN ('RECORD','CURSOR','FAILED_DOCUMENT','RECOVERED_DOCUMENT')) NOT VALID;
ALTER TABLE platform.feed_run_checkpoint_keys
    VALIDATE CONSTRAINT feed_run_checkpoint_keys_key_kind_check;
