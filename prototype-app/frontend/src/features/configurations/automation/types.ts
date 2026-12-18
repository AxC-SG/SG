export type AutomationTrigger = 'MANUAL' | 'SBOM_EVALUATED' | 'INVENTORY_EVALUATED' | 'INTELLIGENCE_UPDATED' | 'SCHEDULE';
export type AutomationScope = 'SOFTWARE_ASSETS' | 'SBOM_APPLICATIONS';
export type AutomationCondition = { field: 'DESCRIPTION' | 'SEVERITY' | 'CVSS' | 'EPSS' | 'EXPLOIT_AVAILABLE' | 'KEV' | 'PATCH_AVAILABLE' | 'ATTACK_VECTOR' | 'ATTACK_COMPLEXITY' | 'CVE_ID' | 'SOURCE'; operator: 'EQ' | 'NE' | 'GTE' | 'LTE' | 'CONTAINS'; value: string };
export type AutomationTicketTarget = 'SERVICENOW' | 'JIRA';
/** ticketTarget: the ticket system for findings the policy creates or reopens; null raises no tickets. */
export type AutomationPolicy = { ticketTarget?: AutomationTicketTarget | null;
  name: string; enabled: boolean; mode: 'CREATE_FINDINGS' | 'INVESTIGATE_THEN_CREATE' | 'INVESTIGATE_ONLY';
  applicationIds: string[]; packageNames: string[]; severities: string[];
  minimumConfidence: number; triggers: AutomationTrigger[]; scheduleHours: number | null;
  scopes?: AutomationScope[]; assetIds?: string[]; softwareIdentityIds?: string[]; bomSourceIds?: string[]; conditions?: AutomationCondition[];
};
export type AutomationPolicyRecord = { id: string; name: string; enabled: boolean; revision: number; config: AutomationPolicy; next_run_at: string | null };
export type AutomationRun = { id: string; policy_id: string; policy_name: string; policy_revision: number; trigger: AutomationTrigger; status: 'QUEUED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'CANCELLED'; attempts: number; error_code: string | null; created_at: string; total: number; processed: number; created: number; updated: number; reopened: number; unchanged: number; skipped: number; investigated: number };
export type AutomationItem = { incident_delivery_id?: string; incident_status?: string; incident_key?: string; incident_error?: string; id: string; asset_name: string; inventory_scope: AutomationScope; package_identity: string; status: string; action: string | null; reason: string | null; finding_id: string | null };
export type AutomationPreview = { assetId: string; assetName: string; scope: AutomationScope; packageIdentity: string; componentIds: string[]; exposures: number };
export type AutomationScopeOptions = { assets: { id: string; name: string; type: string }[]; applications: {id: string; name: string}[]; software: { id: string; name: string; vendor: string | null }[]; bomSources: {id: string; asset_id: string; asset_name: string; source_reference: string | null; supplier: string | null}[] };
