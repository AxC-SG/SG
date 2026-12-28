package com.prototype.vulnwatch.aisecurity.service;

/** Shared SQL for the one question every reader asks: which AI policies run, and did this tenant turn one off. */
public final class AiGridPolicyResolution {
    private AiGridPolicyResolution() {}

    private static final String LIVE = """
            select v.* from platform.ai_grid_policy_versions v
              join platform.ai_grid_policy_distribution d on d.policy_id=v.policy_id and not d.paused
             where v.lifecycle='PUBLISHED'
               and v.evaluation_mode not like 'RUNTIME\\_%' and v.policy_id not like 'AGCF-RT-%'
            """;

    /** The live version of every policy the platform has not paused: at most one row per policy, the same for every tenant. */
    public static String live() { return "(" + LIVE + ")"; }

    /** The live policies the current tenant has not turned off. Needs the tenant's search path. */
    public static String enabled() {
        return "(" + LIVE + " and not exists (select 1 from ai_grid_policy_selections off "
                + "where off.policy_id=v.policy_id and off.selection='DISABLED'))";
    }

    /** ENABLED or DISABLED for a left-joined ai_grid_policy_selections row. */
    public static String selection(String selectionAlias) {
        return "coalesce(" + selectionAlias + ".selection,'ENABLED')";
    }

    /** Attack-path checks that do not run for the current tenant because their policy is off, paused or not live. */
    public static String inactiveCorrelations() {
        return "(select p.evaluation_definition_json#>>'{correlationPath,correlationId}'"
                + " from platform.ai_grid_policy_versions p where p.evaluation_mode='CORRELATION_PATH'"
                + " and p.evaluation_definition_json#>>'{correlationPath,correlationId}' is not null"
                + " and p.policy_id not in (select enabled.policy_id from " + enabled() + " enabled))";
    }
}
