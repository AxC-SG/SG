import type { SourceFormState } from './sourceForm';

type FieldsProps = {
  form: SourceFormState;
  set: <K extends keyof SourceFormState>(key: K, value: SourceFormState[K]) => void;
  /** True when editing a source whose secret is already stored. */
  configured: boolean;
};

function Configured({ configured }: { configured: boolean }) {
  return configured ? <span className="status-pill status-success"> Configured · leave blank to keep</span> : null;
}

const GROUPS_HELP = 'Optional. Group IDs separated by commas; leave empty to read every group.';

/** Entra ID app-registration settings. The client secret is write-only: never prefilled, shown only as configured. */
export function EntraFields({ form, set, configured }: FieldsProps) {
  return (
    <>
      <label>
        <span>Directory (tenant) ID or domain</span>
        <input required autoComplete="off" placeholder="00000000-0000-0000-0000-000000000000 or contoso.com" value={form.directoryTenantId}
          onChange={(event) => set('directoryTenantId', event.target.value)} />
      </label>
      <label>
        <span>Application (client) ID</span>
        <input required autoComplete="off" placeholder="00000000-0000-0000-0000-000000000000" value={form.clientId}
          onChange={(event) => set('clientId', event.target.value)} />
      </label>
      <label>
        <span>Client secret<Configured configured={configured} /></span>
        <input type="password" autoComplete="new-password" required={!configured} value={form.clientSecret}
          onChange={(event) => set('clientSecret', event.target.value)} />
      </label>
      <label>
        <span>Group scope</span>
        <input placeholder={GROUPS_HELP} value={form.groupIds} onChange={(event) => set('groupIds', event.target.value)} />
      </label>
    </>
  );
}

/** Okta org settings. Exactly one of the private key and the API token is saved; both are write-only. */
export function OktaFields({ form, set, configured }: FieldsProps) {
  const key = form.oktaAuth === 'PRIVATE_KEY';
  return (
    <>
      <label>
        <span>Org URL</span>
        <input required type="url" autoComplete="off" placeholder="https://acme.okta.com" value={form.orgUrl}
          onChange={(event) => set('orgUrl', event.target.value)} />
      </label>
      <label>
        <span>Authentication</span>
        <select value={form.oktaAuth} onChange={(event) => set('oktaAuth', event.target.value as 'PRIVATE_KEY' | 'API_TOKEN')}>
          <option value="PRIVATE_KEY">Private key (OAuth service app)</option>
          <option value="API_TOKEN">API token</option>
        </select>
      </label>
      {key && (
        <>
          <label>
            <span>Client ID</span>
            <input required autoComplete="off" value={form.clientId} onChange={(event) => set('clientId', event.target.value)} />
          </label>
          <label>
            <span>Private key (PEM)<Configured configured={configured} /></span>
            <input type="password" spellCheck={false} autoComplete="new-password" required={!configured}
              placeholder="Paste the PEM; line breaks are optional" value={form.privateKeyPem}
              onChange={(event) => set('privateKeyPem', event.target.value)} />
          </label>
        </>
      )}
      {!key && (
        <label>
          <span>API token<Configured configured={configured} /></span>
          <input type="password" autoComplete="new-password" required={!configured} value={form.apiToken}
            onChange={(event) => set('apiToken', event.target.value)} />
        </label>
      )}
      <label>
        <span>Group scope</span>
        <input placeholder={GROUPS_HELP} value={form.groupIds} onChange={(event) => set('groupIds', event.target.value)} />
      </label>
    </>
  );
}
