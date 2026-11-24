import type {
  DirectoryProviderKind,
  EntraSourceRequest,
  IdentitySource,
  IdentitySourceRequest,
  IdentitySourceTable,
  OktaSourceRequest,
  ServiceNowSourceRequest
} from './types';

export const KIND_LABELS: Record<DirectoryProviderKind, string> = { SERVICENOW: 'ServiceNow', ENTRA: 'Microsoft Entra ID', OKTA: 'Okta' };

export const TABLES: Array<{ table: IdentitySourceTable; label: string }> = [
  { table: 'sys_user', label: 'People filter (sys_user)' },
  { table: 'sys_user_group', label: 'Groups filter (sys_user_group)' },
  { table: 'sys_user_grmember', label: 'Memberships filter (sys_user_grmember)' }
];

/** Every field of every kind; the form shows the ones for the selected kind. Secrets start empty and are never prefilled. */
export type SourceFormState = {
  kind: DirectoryProviderKind;
  displayName: string;
  schedule: string;
  // ServiceNow
  instanceUrl: string;
  authType: 'BASIC' | 'BEARER';
  username: string;
  secret: string;
  filters: Partial<Record<IdentitySourceTable, string>>;
  // Entra and Okta
  clientId: string;
  groupIds: string;
  // Entra
  directoryTenantId: string;
  clientSecret: string;
  // Okta
  orgUrl: string;
  oktaAuth: 'PRIVATE_KEY' | 'API_TOKEN';
  privateKeyPem: string;
  apiToken: string;
};

export function initialForm(source: IdentitySource | null, kind: DirectoryProviderKind = 'SERVICENOW'): SourceFormState {
  const config = source?.config ?? {};
  return {
    kind: source && source.kind !== 'MANUAL' && source.kind !== 'CSV' ? source.kind : kind,
    displayName: source?.displayName ?? '',
    schedule: source?.schedule ?? 'PT24H',
    instanceUrl: source?.instanceUrl ?? '',
    authType: source?.authType ?? 'BASIC',
    username: '',
    secret: '',
    filters: { ...(source?.filters ?? {}) },
    clientId: config.clientId ?? '',
    groupIds: (config.groupIds ?? []).join(', '),
    directoryTenantId: config.directoryTenantId ?? '',
    clientSecret: '',
    orgUrl: config.orgUrl ?? '',
    oktaAuth: config.authMode ?? 'PRIVATE_KEY',
    privateKeyPem: '',
    apiToken: ''
  };
}

const blank = (value: string) => value.trim() === '';

export function isValid(form: SourceFormState, editing: boolean): boolean {
  if (blank(form.displayName)) return false;
  if (form.kind === 'ENTRA') {
    return !blank(form.directoryTenantId) && !blank(form.clientId) && (editing || !blank(form.clientSecret));
  }
  if (form.kind === 'OKTA') {
    const secret = form.oktaAuth === 'PRIVATE_KEY' ? form.privateKeyPem : form.apiToken;
    return !blank(form.orgUrl) && (form.oktaAuth === 'API_TOKEN' || !blank(form.clientId)) && (editing || !blank(secret));
  }
  return !blank(form.instanceUrl) && (form.authType === 'BEARER' || !blank(form.username)) && (editing || !blank(form.secret));
}

const groupList = (value: string) => value.split(/[\s,]+/).filter((id) => id !== '');
const optional = (value: string) => (blank(value) ? null : value.trim());

export function toPayload(form: SourceFormState, version?: number): IdentitySourceRequest {
  const common = { displayName: form.displayName.trim(), schedule: optional(form.schedule), ...(version === undefined ? {} : { version }) };
  if (form.kind === 'ENTRA') {
    const entra: EntraSourceRequest = {
      kind: 'ENTRA', ...common, directoryTenantId: form.directoryTenantId.trim(), clientId: form.clientId.trim(),
      clientSecret: blank(form.clientSecret) ? null : form.clientSecret, groupIds: groupList(form.groupIds)
    };
    return entra;
  }
  if (form.kind === 'OKTA') {
    const key = form.oktaAuth === 'PRIVATE_KEY';
    const okta: OktaSourceRequest = {
      kind: 'OKTA', ...common, orgUrl: form.orgUrl.trim(), clientId: key ? optional(form.clientId) : null,
      privateKeyPem: key && !blank(form.privateKeyPem) ? form.privateKeyPem : null,
      apiToken: !key && !blank(form.apiToken) ? form.apiToken : null, groupIds: groupList(form.groupIds)
    };
    return okta;
  }
  const filters = Object.fromEntries(Object.entries(form.filters).filter(([, value]) => !blank(value ?? '')));
  const serviceNow: ServiceNowSourceRequest = {
    kind: 'SERVICENOW', ...common, instanceUrl: form.instanceUrl.trim(), authType: form.authType,
    username: form.authType === 'BASIC' ? form.username.trim() : null, secret: blank(form.secret) ? null : form.secret, filters
  };
  return serviceNow;
}
