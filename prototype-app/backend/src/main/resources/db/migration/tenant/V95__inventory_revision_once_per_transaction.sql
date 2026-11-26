-- migration-guard: tenant-only
-- With incremental correlation off (the default), schedule_inventory_correlation() bumped
-- platform.tenant_intelligence_processing.required_revision once for every inserted, updated or deleted
-- inventory_components row. A 100,000-row import therefore updated one platform row 100,000 times in one transaction,
-- which made the insert about 46 times slower. Replace the V81 function so the bump happens once per tenant per
-- transaction. Nothing else changes: the V81 ownership-only skip, the cpe_map handling and the incremental branch are
-- copied as they are. The existing triggers call the function by name, so they stay as they are.

CREATE OR REPLACE FUNCTION ${tenantSchema}.schedule_inventory_correlation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    selected_tenant uuid := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
    incremental boolean;
    bump_flag text := 'vulnwatch.inventory_revision_' || replace(selected_tenant::text, '-', '');
BEGIN
    SELECT inventory_incremental_correlation_enabled INTO incremental
    FROM ${tenantSchema}.inventory_correlation_settings WHERE tenant_id = selected_tenant;

    IF NOT coalesce(incremental, false) THEN
        -- Ownership linking (OwnershipSubjectService.registerOccurrences / retireOccurrences) sets or clears only
        -- ownership_subject_id. That is not an inventory change, so it must not schedule a full-tenant re-evaluation.
        -- Nested, not AND-ed: PL/pgSQL does not promise short-circuit evaluation, and the cpe_map rows that share
        -- this function have no ownership_subject_id field.
        IF TG_TABLE_NAME = 'inventory_components' AND TG_OP = 'UPDATE' THEN
            IF OLD.ownership_subject_id IS DISTINCT FROM NEW.ownership_subject_id
               AND to_jsonb(OLD) - 'ownership_subject_id' = to_jsonb(NEW) - 'ownership_subject_id' THEN
                RETURN NULL;
            END IF;
        END IF;
        -- One bump per tenant per transaction: the evaluator only needs to see that the revision rose, and a bump per
        -- row made a 100,000-row import update the same platform row 100,000 times (about 45 s, and the row stays
        -- locked for the import either way). The flag is transaction-local, so a savepoint rollback also undoes it.
        IF TG_TABLE_NAME = 'inventory_components'
           AND current_setting(bump_flag, true) IS DISTINCT FROM 'bumped' THEN
            INSERT INTO platform.tenant_intelligence_processing (tenant_id) VALUES (selected_tenant)
            ON CONFLICT (tenant_id) DO UPDATE
            SET required_revision = tenant_intelligence_processing.required_revision + 1,
                status = 'PENDING', updated_at = now(), last_error = NULL;
            PERFORM set_config(bump_flag, 'bumped', true);
        END IF;
        RETURN NULL;
    END IF;

    IF TG_TABLE_NAME = 'inventory_component_cpe_map' THEN
        IF TG_OP = 'UPDATE' THEN
            IF ROW(OLD.component_id, OLD.cpe_id, OLD.observed_version)
                IS NOT DISTINCT FROM ROW(NEW.component_id, NEW.cpe_id, NEW.observed_version) THEN
                RETURN NULL;
            END IF;
            IF OLD.component_id <> NEW.component_id THEN
                PERFORM ${tenantSchema}.enqueue_inventory_component_delta(selected_tenant, OLD.component_id);
            END IF;
        END IF;
        PERFORM ${tenantSchema}.enqueue_inventory_component_delta(selected_tenant,
            CASE WHEN TG_OP = 'DELETE' THEN OLD.component_id ELSE NEW.component_id END);
        RETURN NULL;
    END IF;

    -- Ingest timestamps and upload IDs change on rediscovery. Compare the matching,
    -- evidence and lifecycle values so those bookkeeping updates do not enqueue work.
    IF TG_OP = 'UPDATE' AND ROW(
        OLD.asset_id, OLD.component_status, OLD.component_digest, OLD.ecosystem, OLD.package_name,
        OLD.package_group, OLD.license, OLD.scope, OLD.version, OLD.purl, OLD.normalized_name,
        OLD.normalized_purl, OLD.normalized_version, OLD.coord_key, OLD.software_identity_id,
        OLD.manual_identity_id, OLD.bom_evidence_state, OLD.eol_slug, OLD.eol_cycle, OLD.eol_date,
        OLD.is_eol, OLD.eol_support_end_date, OLD.support_phase
    ) IS NOT DISTINCT FROM ROW(
        NEW.asset_id, NEW.component_status, NEW.component_digest, NEW.ecosystem, NEW.package_name,
        NEW.package_group, NEW.license, NEW.scope, NEW.version, NEW.purl, NEW.normalized_name,
        NEW.normalized_purl, NEW.normalized_version, NEW.coord_key, NEW.software_identity_id,
        NEW.manual_identity_id, NEW.bom_evidence_state, NEW.eol_slug, NEW.eol_cycle, NEW.eol_date,
        NEW.is_eol, NEW.eol_support_end_date, NEW.support_phase
    ) THEN
        RETURN NULL;
    END IF;

    PERFORM ${tenantSchema}.enqueue_inventory_component_delta(selected_tenant,
        CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END);
    RETURN NULL;
END;
$$;
