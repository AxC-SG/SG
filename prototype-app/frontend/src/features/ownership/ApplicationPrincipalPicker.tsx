import React from 'react';
import { useOwnershipPrincipalQuery, useOwnershipPrincipalsQuery } from './queries';

const DEBOUNCE_MS = 250;

/**
 * Picks an application principal (finding assignee, investigation lead) from the active members of this workspace.
 * Search is by display name; no email is ever shown. A stored ID that is no longer an active member is kept visible as
 * "Unavailable member" so the owner is not silently dropped.
 */
export function ApplicationPrincipalPicker({ value, onChange, label }: {
  value: string | null; onChange: (id: string | null) => void; label: string;
}) {
  const uid = React.useId();
  const [text, setText] = React.useState('');
  const [q, setQ] = React.useState('');
  React.useEffect(() => {
    const timer = setTimeout(() => setQ(text.trim()), DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [text]);
  const results = useOwnershipPrincipalsQuery(q);
  const selected = useOwnershipPrincipalQuery(value);
  const options = results.data ?? [];
  const listed = value !== null && options.some((principal) => principal.id === value);

  return (
    <div className="field-group">
      <label htmlFor={`${uid}-search`}>{`${label} — search people`}</label>
      <input id={`${uid}-search`} type="search" value={text} maxLength={100} autoComplete="off" placeholder="Search by name"
        onChange={(event) => setText(event.target.value)} />
      <label htmlFor={`${uid}-select`}>{label}</label>
      <select id={`${uid}-select`} value={value ?? ''} onChange={(event) => onChange(event.target.value || null)}>
        <option value="">Unassigned</option>
        {value !== null && !listed && (
          <option value={value}>{selected.data ? selected.data.displayName : selected.isError ? 'Unavailable member' : 'Loading…'}</option>
        )}
        {options.map((principal) => <option key={principal.id} value={principal.id}>{principal.displayName}</option>)}
      </select>
      {results.isError && <div className="notice error" role="alert">People could not be loaded.</div>}
      {results.isSuccess && options.length === 0 && <p className="panel-caption" role="status">No active members match.</p>}
    </div>
  );
}
