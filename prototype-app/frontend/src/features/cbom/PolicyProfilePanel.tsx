import { useQuery, useQueryClient } from '@tanstack/react-query';
import React from 'react';
import { api, ApiError, type CbomCryptoFunctionClass, type PqcProfileOverrides } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { formatDate, FUNCTION_LABELS } from './labels';

const DEADLINE_FUNCTIONS: CbomCryptoFunctionClass[] = ['KEY_ESTABLISHMENT', 'SIGNATURE'];

type Draft = { profileId: string; overrides: PqcProfileOverrides; maxEvidenceAgeDays: number };

/** Problems the API names when an override would loosen the profile. */
function problemsOf(error: unknown): string[] {
  if (error instanceof ApiError && typeof error.body === 'object' && error.body !== null) {
    const problems = (error.body as { problems?: unknown }).problems;
    if (Array.isArray(problems)) return problems.filter((problem): problem is string => typeof problem === 'string');
  }
  return [];
}

/** Tenant PQC policy profile: which published timeline applies, with tighten-only overrides. */
export function PolicyProfilePanel() {
  const actor = useActor();
  const isTenantAdmin = hasRole(actor, 'TENANT_ADMIN');
  const client = useQueryClient();
  const query = useQuery({ queryKey: ['cbom-policy-profile'], queryFn: () => api.getCbomPolicyProfile() });
  const data = query.data;
  // Edits start from the saved selection; null means "not edited".
  const [edited, setDraft] = React.useState<Draft | null>(null);
  const initial: Draft | null = data ? { profileId: data.profileId, overrides: data.overrides ?? {}, maxEvidenceAgeDays: data.maxEvidenceAgeDays } : null;
  const draft = edited ?? initial;
  const [busy, setBusy] = React.useState(false);
  const [message, setMessage] = React.useState<{ tone: 'success' | 'error'; text: string; problems: string[] } | null>(null);

  const selected = data?.profiles.find((profile) => profile.id === draft?.profileId) ?? data?.effective;
  const editable = isTenantAdmin && !busy;

  function setDeadline(fn: CbomCryptoFunctionClass, field: 'deprecateAfter' | 'disallowAfter', value: string) {
    setDraft((previous) => {
      const current = previous ?? initial;
      if (!current) return previous;
      const deadlines = { ...(current.overrides.deadlines ?? {}) };
      const next = { deprecateAfter: deadlines[fn]?.deprecateAfter ?? null, disallowAfter: deadlines[fn]?.disallowAfter ?? null, [field]: value || null };
      if (!next.deprecateAfter && !next.disallowAfter) delete deadlines[fn]; else deadlines[fn] = next;
      return { ...current, overrides: { ...current.overrides, deadlines } };
    });
  }

  function setNumber(field: 'minimumClassicalBits' | 'hndlSecrecyYears', value: string) {
    setDraft((previous) => { const current = previous ?? initial; return current && { ...current, overrides: { ...current.overrides, [field]: value === '' ? null : Number(value) } }; });
  }

  async function save() {
    if (!draft) return;
    setBusy(true);
    setMessage(null);
    try {
      const saved = await api.putCbomPolicyProfile(draft);
      setMessage({ tone: 'success', problems: [],
        text: `Profile saved. ${saved.reevaluatedCboms ?? 0} active CBOMs were re-evaluated with the new deadlines.` });
      setDraft(null);
      await client.invalidateQueries({ queryKey: ['cbom-policy-profile'] });
    } catch (failure) {
      setMessage({ tone: 'error', problems: problemsOf(failure),
        text: failure instanceof Error ? failure.message : 'The policy profile could not be saved.' });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel cbom-policy-profile-panel">
      <div className="panel-header">
        <h3>PQC policy profile</h3>
        {data && <span className="panel-caption">{data.effective.name} · version {data.profileVersion}{data.updatedBy ? ` · changed by ${data.updatedBy}` : ''}</span>}
      </div>
      <AsyncSection state={query.isPending ? 'pending' : query.isError ? 'error' : 'ready'} loadingLabel="Loading policy profile…"
        errorMessage="The PQC policy profile could not be loaded." onRetry={() => void query.refetch()} retryLabel="Retry policy profile">
        {data && draft && selected && (
          <>
            <p className="panel-caption" style={{ marginTop: 0 }}>
              The profile sets the migration deadline on every quantum-vulnerable finding. Overrides can only make it stricter.
              It also decides which post-quantum algorithms count as ready{selected.custom ? '; a custom profile uses the NIST list' : ''}.
            </p>
            <label className="form-field">
              <span>Profile</span>
              <select value={draft.profileId} disabled={!editable} aria-label="Policy profile"
                onChange={(event) => setDraft({ ...draft, profileId: event.target.value, overrides: {} })}>
                {data.profiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
              </select>
            </label>
            {selected.citationUrl && (
              <p className="panel-caption"><a href={selected.citationUrl} target="_blank" rel="noreferrer">Source: {selected.name}</a></p>
            )}
            <table className="data-table">
              <thead><tr><th>Function</th><th>Deprecated after</th><th>Disallowed after</th><th>Your deprecation date</th><th>Your disallow date</th></tr></thead>
              <tbody>
                {DEADLINE_FUNCTIONS.map((fn) => (
                  <tr key={fn}>
                    <td>{FUNCTION_LABELS[fn]}</td>
                    <td>{formatDate(selected.deadlines[fn]?.deprecateAfter)}</td>
                    <td>{formatDate(selected.deadlines[fn]?.disallowAfter)}</td>
                    <td><input type="date" aria-label={`${FUNCTION_LABELS[fn]} deprecation override`} disabled={!editable}
                      value={draft.overrides.deadlines?.[fn]?.deprecateAfter ?? ''} onChange={(event) => setDeadline(fn, 'deprecateAfter', event.target.value)} /></td>
                    <td><input type="date" aria-label={`${FUNCTION_LABELS[fn]} disallow override`} disabled={!editable}
                      value={draft.overrides.deadlines?.[fn]?.disallowAfter ?? ''} onChange={(event) => setDeadline(fn, 'disallowAfter', event.target.value)} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="form-row" style={{ display: 'flex', gap: 16, marginTop: 12 }}>
              <label className="form-field">
                <span>Minimum classical key size (profile {selected.minimumClassicalBits} bits)</span>
                <input type="number" min={selected.minimumClassicalBits} max={16384} step={1024} disabled={!editable}
                  aria-label="Minimum classical key size" value={draft.overrides.minimumClassicalBits ?? ''}
                  onChange={(event) => setNumber('minimumClassicalBits', event.target.value)} />
              </label>
              <label className="form-field">
                <span>Harvest-now-decrypt-later threshold (profile {selected.hndlSecrecyYears} years)</span>
                <input type="number" min={0} max={selected.hndlSecrecyYears} disabled={!editable}
                  aria-label="Harvest-now-decrypt-later threshold" value={draft.overrides.hndlSecrecyYears ?? ''}
                  onChange={(event) => setNumber('hndlSecrecyYears', event.target.value)} />
              </label>
              <label className="form-field">
                <span>Treat CBOM evidence as stale after (days)</span>
                <input type="number" min={7} max={730} disabled={!editable} aria-label="Maximum evidence age"
                  value={draft.maxEvidenceAgeDays}
                  onChange={(event) => setDraft({ ...draft, maxEvidenceAgeDays: Number(event.target.value) })} />
              </label>
            </div>
            {isTenantAdmin ? (
              <div className="button-row" style={{ marginTop: 12 }}>
                <button type="button" className="button button-primary" disabled={busy} onClick={() => void save()}>Save profile</button>
              </div>
            ) : <p className="panel-caption">Only a tenant administrator can change the profile.</p>}
            {message && (
              <div className={message.tone === 'error' ? 'form-error' : 'form-success'} role={message.tone === 'error' ? 'alert' : 'status'}>
                <p style={{ margin: 0 }}>{message.text}</p>
                {message.problems.length > 1 && <ul>{message.problems.map((problem) => <li key={problem}>{problem}</li>)}</ul>}
              </div>
            )}
          </>
        )}
      </AsyncSection>
    </div>
  );
}
