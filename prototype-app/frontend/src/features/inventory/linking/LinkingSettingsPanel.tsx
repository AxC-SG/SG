import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AsyncSection } from '../../../components/AsyncSection';
import { canonicalAssetsApi } from './api';
import { readerLabel } from './format';
import { READERS_QUERY_KEY, useCanonicalReaders } from './queries';
import type { CanonicalReader, ExclusionKind } from './types';

const READERS: CanonicalReader[] = ['INVENTORY_HOSTS', 'ASSET_COUNTS', 'FINDINGS_GROUPING', 'SLA', 'OWNERSHIP', 'TICKETS', 'CAMPAIGNS'];
const KINDS: Array<{ value: ExclusionKind; label: string }> = [
  { value: 'SERIAL', label: 'Serial number' },
  { value: 'BIOS_UUID', label: 'BIOS UUID' },
  { value: 'MAC', label: 'MAC address' },
  { value: 'HOSTNAME', label: 'Hostname' },
  { value: 'IP', label: 'IP address' }
];

/**
 * Linking settings for administrators: pause automatic linking, switch each consumer to linked assets, and add values
 * that must never link two assets (on top of the built-in lists, which cannot be removed).
 */
export function LinkingSettingsPanel(): React.ReactElement {
  const queryClient = useQueryClient();
  const [error, setError] = React.useState<string | null>(null);
  const [kind, setKind] = React.useState<ExclusionKind>('SERIAL');
  const [value, setValue] = React.useState('');
  const [reason, setReason] = React.useState('');
  const settingsQuery = useQuery({ queryKey: ['inventory', 'canonical-asset', 'settings'], queryFn: () => canonicalAssetsApi.settings() });
  const readersQuery = useCanonicalReaders();
  const exclusionsQuery = useQuery({ queryKey: ['inventory', 'canonical-asset', 'exclusions'], queryFn: () => canonicalAssetsApi.exclusions() });
  const onError = (failure: Error) => setError(failure.message);
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['inventory', 'canonical-asset'] });

  const pause = useMutation({ mutationFn: (paused: boolean) => canonicalAssetsApi.setPaused(paused), onSuccess: refresh, onError });
  const reader = useMutation({
    mutationFn: ({ name, enabled }: { name: CanonicalReader; enabled: boolean }) => canonicalAssetsApi.setReader(name, enabled),
    onSuccess: (readers) => { queryClient.setQueryData(READERS_QUERY_KEY, readers); setError(null); },
    onError
  });
  const add = useMutation({
    mutationFn: () => canonicalAssetsApi.addExclusion(kind, value, reason),
    onSuccess: async () => { setValue(''); setReason(''); setError(null); await refresh(); },
    onError
  });
  const remove = useMutation({ mutationFn: (id: string) => canonicalAssetsApi.removeExclusion(id), onSuccess: refresh, onError });

  const paused = settingsQuery.data?.autoLinkPaused ?? false;
  const exclusions = exclusionsQuery.data ?? [];
  return (
    <div className="inv-link-settings">
      <fieldset className="inv-link-settings-group">
        <legend>Automatic linking</legend>
        <label className="inv-link-toggle">
          <input type="checkbox" checked={paused} disabled={settingsQuery.isPending || pause.isPending}
                 onChange={(event) => pause.mutate(event.target.checked)} />
          <span>Pause automatic linking (existing links and manual decisions stay)</span>
        </label>
      </fieldset>

      <fieldset className="inv-link-settings-group">
        <legend>Use linked assets in</legend>
        <p className="panel-caption">Each area switches on its own; until then it keeps counting every source record.</p>
        {READERS.map((name) => {
          const { label, description } = readerLabel(name);
          return (
            <label key={name} className="inv-link-toggle">
              <input type="checkbox" checked={Boolean(readersQuery.data?.[name])} disabled={!readersQuery.data || reader.isPending}
                     onChange={(event) => reader.mutate({ name, enabled: event.target.checked })} />
              <span><strong>{label}</strong> — {description}</span>
            </label>
          );
        })}
      </fieldset>

      <fieldset className="inv-link-settings-group">
        <legend>Values that never link assets</legend>
        <p className="panel-caption">
          Add values your tools report for many machines, such as a serial number shared by cloned VMs. Built-in values
          (placeholder serials, loopback addresses, generic hostnames) always apply.
        </p>
        <form className="form-grid" onSubmit={(event) => { event.preventDefault(); if (value.trim()) add.mutate(); }}>
          <label>
            <span>Kind</span>
            <select value={kind} onChange={(event) => setKind(event.target.value as ExclusionKind)} aria-label="Exclusion kind">
              {KINDS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
            </select>
          </label>
          <label>
            <span>Value</span>
            <input value={value} onChange={(event) => setValue(event.target.value)} aria-label="Excluded value" />
          </label>
          <label>
            <span>Reason</span>
            <input value={reason} onChange={(event) => setReason(event.target.value)} aria-label="Exclusion reason" />
          </label>
          <div>
            <button type="submit" className="btn btn-secondary btn-sm" disabled={!value.trim() || add.isPending}>Add exclusion</button>
          </div>
        </form>
        <AsyncSection
          state={exclusionsQuery.isPending ? 'pending' : exclusionsQuery.isError ? 'error' : exclusions.length === 0 ? 'empty' : 'ready'}
          loadingLabel="Loading exclusions…"
          emptyMessage="No values added for this workspace."
          errorMessage="Exclusions are unavailable right now."
          onRetry={() => void exclusionsQuery.refetch()}
          retryLabel="Retry exclusions"
          retrying={exclusionsQuery.isFetching}
        >
          <ul aria-label="Excluded values">
            {exclusions.map((exclusion) => (
              <li key={exclusion.id}>
                <span className="cvd-signal-pill">{KINDS.find((k) => k.value === exclusion.kind)?.label ?? exclusion.kind}</span>{' '}
                <span className="mono">{exclusion.value}</span>
                {exclusion.reason && <span className="panel-caption"> — {exclusion.reason}</span>}{' '}
                <button type="button" className="btn btn-ghost btn-sm" disabled={remove.isPending}
                        onClick={() => remove.mutate(exclusion.id)}>
                  Remove {exclusion.value}
                </button>
              </li>
            ))}
          </ul>
        </AsyncSection>
      </fieldset>
      {error && <p role="alert" className="panel-caption">{error}</p>}
    </div>
  );
}
