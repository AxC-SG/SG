import React from 'react';
import { ownershipErrorText } from './errors';
import { OwnershipFormDialog } from './OwnershipFormDialog';
import { EntraFields, OktaFields } from './ProviderSourceFields';
import { useSaveIdentitySourceMutation } from './queries';
import { initialForm, isValid, KIND_LABELS, type SourceFormState, TABLES, toPayload } from './sourceForm';
import type { DirectoryProviderKind, IdentitySource } from './types';

type Props = {
  /** null closes the dialog; 'new' adds a source; otherwise the source to edit. */
  source: IdentitySource | 'new' | null;
  onClose: () => void;
  onSaved: (source: IdentitySource) => void;
};

const DESCRIPTIONS: Record<DirectoryProviderKind, string> = {
  SERVICENOW: 'Use a dedicated integration account with read access to sys_user, sys_user_group and sys_user_grmember only. The source starts disabled.',
  ENTRA: 'Register an application in Entra ID with the application permissions User.Read.All, Group.Read.All and GroupMember.Read.All (admin consent). Entra brings in people, groups and team membership only. The source starts disabled.',
  OKTA: 'Create an API service app (private key) or an API token with read-only access to users and groups. Okta brings in people, groups and team membership only. The source starts disabled.'
};

/**
 * Add or edit an identity source (Phase 0B contract §1.1–§1.2; Release 3 adds Entra ID and Okta). Secrets are write-only:
 * they are never shown or prefilled, and leaving them blank keeps the stored one unless the endpoint or account changes.
 * Changing the endpoint, scope or a filter returns an enabled source to Disabled, because enabling needs a preview of the new scope.
 */
export function SourceFormDialog({ source, onClose, onSaved }: Props) {
  const editing = source !== null && source !== 'new' ? source : null;
  const save = useSaveIdentitySourceMutation();
  const nameRef = React.useRef<HTMLInputElement>(null);
  const [form, setForm] = React.useState<SourceFormState>(() => initialForm(editing));
  const set = <K extends keyof SourceFormState>(key: K, value: SourceFormState[K]) => setForm((f) => ({ ...f, [key]: value }));
  const kindLabel = KIND_LABELS[form.kind];
  const valid = isValid(form, editing !== null);

  const submit = () => save.mutate({ sourceId: editing?.id ?? null, payload: toPayload(form, editing?.version) }, { onSuccess: onSaved });

  return (
    <OwnershipFormDialog
      isOpen={source !== null}
      title={editing ? `Edit ${editing.displayName}` : `Add ${kindLabel} source`}
      description={editing
        ? 'Stored credentials are never shown. Leave a secret blank to keep it; changing the endpoint, application or account needs the secret again. Changing the endpoint, scope or a filter disables the source until it is previewed and enabled again.'
        : DESCRIPTIONS[form.kind]}
      submitLabel={editing ? 'Save source' : 'Add source'}
      busy={save.isPending}
      busyMessage="Saving the source…"
      error={save.isError ? ownershipErrorText(save.error, 'The source could not be saved.') : null}
      submitDisabled={!valid}
      onSubmit={submit}
      onClose={onClose}
      initialFocusRef={nameRef}
    >
      {editing === null && (
        <label>
          <span>Source type</span>
          <select value={form.kind} onChange={(event) => setForm({ ...initialForm(null, event.target.value as DirectoryProviderKind), displayName: form.displayName })}>
            {(Object.keys(KIND_LABELS) as DirectoryProviderKind[]).map((kind) => <option key={kind} value={kind}>{KIND_LABELS[kind]}</option>)}
          </select>
        </label>
      )}
      <label>
        <span>Name</span>
        <input ref={nameRef} required value={form.displayName} onChange={(event) => set('displayName', event.target.value)} />
      </label>
      {form.kind === 'ENTRA' && <EntraFields form={form} set={set} configured={editing?.hasCredentials === true} />}
      {form.kind === 'OKTA' && <OktaFields form={form} set={set} configured={editing?.hasCredentials === true} />}
      {form.kind === 'SERVICENOW' && <ServiceNowFields form={form} set={set} editing={editing !== null} />}
      <label>
        <span>Schedule (ISO-8601, PT15M to P7D)</span>
        <input placeholder="PT24H" value={form.schedule} onChange={(event) => set('schedule', event.target.value)} />
      </label>
      {form.kind === 'SERVICENOW' && TABLES.map(({ table, label }) => (
        <label key={table}>
          <span>{label}</span>
          <input placeholder="Optional encoded query, e.g. active=true" value={form.filters[table] ?? ''}
            onChange={(event) => set('filters', { ...form.filters, [table]: event.target.value })} />
        </label>
      ))}
    </OwnershipFormDialog>
  );
}

function ServiceNowFields({ form, set, editing }: { form: SourceFormState; set: <K extends keyof SourceFormState>(key: K, value: SourceFormState[K]) => void; editing: boolean }) {
  return (
    <>
      <label>
        <span>Instance URL</span>
        <input required type="url" placeholder="https://acme.service-now.com" value={form.instanceUrl}
          onChange={(event) => set('instanceUrl', event.target.value)} />
      </label>
      <label>
        <span>Authentication</span>
        <select value={form.authType} onChange={(event) => set('authType', event.target.value as 'BASIC' | 'BEARER')}>
          <option value="BASIC">Username and password</option>
          <option value="BEARER">Bearer token</option>
        </select>
      </label>
      {form.authType === 'BASIC' && (
        <label>
          <span>Integration account username</span>
          <input required autoComplete="off" value={form.username} onChange={(event) => set('username', event.target.value)} />
        </label>
      )}
      <label>
        <span>{form.authType === 'BASIC' ? 'Password' : 'Token'}{editing ? ' (leave blank to keep)' : ''}</span>
        <input type="password" autoComplete="new-password" required={!editing} value={form.secret}
          onChange={(event) => set('secret', event.target.value)} />
      </label>
    </>
  );
}
