// ── Identity sources (Phase 0B contract §1.1–§1.7) ───────────────────────────────────────────────────────────────

export type IdentitySourceState = 'DISABLED' | 'ENABLED' | 'PAUSED' | 'ERROR';

export type IdentitySourceTable = 'sys_user' | 'sys_user_group' | 'sys_user_grmember';

export type DirectoryProviderKind = 'SERVICENOW' | 'ENTRA' | 'OKTA';

/** The non-secret settings of an Entra or Okta source, as the server stores them. Secrets are never part of it. */
export type IdentitySourceConfig = {
  directoryTenantId?: string;
  clientId?: string;
  orgUrl?: string;
  authMode?: 'PRIVATE_KEY' | 'API_TOKEN';
  groupIds?: string[];
};

/** Credentials are write-only: the server reports only whether they exist. */
export type IdentitySource = {
  id: string;
  kind: 'MANUAL' | 'CSV' | DirectoryProviderKind;
  displayName: string;
  instanceUrl: string | null;
  authType: 'BASIC' | 'BEARER' | null;
  hasCredentials: boolean;
  filters: Partial<Record<IdentitySourceTable, string>>;
  config?: IdentitySourceConfig;
  schedule: string | null;
  state: IdentitySourceState;
  health: 'UNKNOWN' | 'HEALTHY' | 'DEGRADED' | 'FAILING';
  lastSuccessAt: string | null;
  lastError: string | null;
  version: number;
};

/** A null secret keeps the stored one; the server refuses that when the URL, auth type or username changes. */
export type ServiceNowSourceRequest = {
  kind: 'SERVICENOW';
  displayName: string;
  instanceUrl: string;
  authType: 'BASIC' | 'BEARER';
  username: string | null;
  secret: string | null;
  filters: Partial<Record<IdentitySourceTable, string>>;
  schedule: string | null;
  version?: number;
};

/** Entra ID app registration. An empty group list means every group. A null secret keeps the stored one. */
export type EntraSourceRequest = {
  kind: 'ENTRA';
  displayName: string;
  directoryTenantId: string;
  clientId: string;
  clientSecret: string | null;
  groupIds: string[];
  schedule: string | null;
  version?: number;
};

/** Okta org. Exactly one of privateKeyPem and apiToken when saving credentials; both null keeps the stored one. */
export type OktaSourceRequest = {
  kind: 'OKTA';
  displayName: string;
  orgUrl: string;
  clientId: string | null;
  privateKeyPem: string | null;
  apiToken: string | null;
  groupIds: string[];
  schedule: string | null;
  version?: number;
};

export type IdentitySourceRequest = ServiceNowSourceRequest | EntraSourceRequest | OktaSourceRequest;

export type IdentitySourceTableCheck = { table: string; outcome: 'READABLE' | 'DENIED'; rowCount: number | null };

export type IdentitySourceConnectionTest = {
  succeeded: boolean;
  failure: string | null;
  message: string;
  tables: IdentitySourceTableCheck[];
};

/** Samples carry full names and emails for tenant admins only (§1.6); they are shown, never stored. */
export type IdentitySourcePreview = {
  succeeded: boolean;
  failure: string | null;
  message: string;
  tables: Array<{ table: string; outcome: 'READABLE' | 'DENIED'; rowCount: number | null; samples: Array<Record<string, string>> }>;
  previewToken: string | null;
  expiresAt: string | null;
};

export type IdentitySourceSyncRequest = { runId: string; complete: boolean };

// ── Group-to-team mappings (Phase 0B contract §1.8) ──────────────────────────────────────────────────────────────
