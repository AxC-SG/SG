import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useLocation, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import { AsyncSection } from '../components/AsyncSection';
import { FrameworkLogos } from '../features/ai-security/FrameworkLogos';
import { PolicyLastChange } from '../features/ai-security/PolicyLastChange';
import { catalogStatus, catalogStatusClass, type CatalogStatus } from '../features/ai-security/catalogStatus';
import { usePolicyPause } from '../features/ai-security/usePolicyPause';
import { PlatformCbomRulesPanel } from '../features/cbom/PlatformCbomRulesPanel';
import { formatLabel, severityClassName } from '../features/cve-workbench/formatting';
import { pathForPlatformPolicyDetail } from '../app/routes';
import type { AiGridCatalogPolicy } from '../features/ai-security/types';

const STATUSES: CatalogStatus[] = ['LIVE', 'PAUSED', 'DRAFT', 'RETIRED'];
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const PROVIDERS: Record<string, string> = { AWS: 'AWS', AZURE: 'Azure', MULTI_CLOUD: 'Multi-cloud' };
const FILTERS = ['q', 'status', 'severity', 'provider', 'control'] as const;
type Filter = typeof FILTERS[number];

function controlIds(policy: AiGridCatalogPolicy): string[] {
  return Array.from(new Set((policy.frameworkMappings as Array<{ controlId?: string }>).flatMap((mapping) => mapping.controlId ? [mapping.controlId] : [])));
}

/** The statuses a row shows, which are also the ones it is counted and filtered by: a draft can be paused as well. */
function statuses(policy: AiGridCatalogPolicy): CatalogStatus[] {
  const status = catalogStatus(policy);
  return status === 'DRAFT' && policy.paused ? ['DRAFT', 'PAUSED'] : [status];
}

/** Resource types without their provider prefix, which the row already shows. No types means the policy is not limited to any. */
function appliesTo(policy: AiGridCatalogPolicy): string[] {
  const types = policy.nativeKinds.length > 0 ? policy.nativeKinds : policy.artifactTypes;
  return types.length > 0 ? types.map((type) => formatLabel(type.replace(/^(AWS|AZURE)_/, ''))) : ['Any AI resource'];
}

/** What needs attention first: paused, then by severity; withdrawn policies last. */
function byAttention(left: AiGridCatalogPolicy, right: AiGridCatalogPolicy): number {
  const rank = (policy: AiGridCatalogPolicy) => catalogStatus(policy) === 'RETIRED' ? 2 : policy.paused ? 0 : 1;
  return rank(left) - rank(right)
    || SEVERITIES.indexOf(left.severity) - SEVERITIES.indexOf(right.severity)
    || left.name.localeCompare(right.name);
}

function FilterPills({ label, options, value, onChange }: {
  label: string;
  options: Array<{ value: string; label: string }>;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <div className="ai-policy-severity-pills" role="group" aria-label={label}>
      <span className="ai-policy-severity-pills-label">{label}</span>
      <div className="ai-policy-severity-pills-row">
        {[{ value: '', label: 'All' }, ...options].map((option) => (
          <button key={option.value} type="button" aria-pressed={value === option.value}
            className={`ai-policy-severity-pill${value === option.value ? ' is-active' : ''}`} onClick={() => onChange(option.value)}>
            {option.label}
          </button>
        ))}
      </div>
    </div>
  );
}

export function PlatformAiPolicyStudio() {
  const location = useLocation();
  const [params, setParams] = useSearchParams();
  const filter = (key: Filter) => params.get(key) ?? '';
  const [query, status, severity, provider, control] = FILTERS.map(filter);
  const setFilter = (key: Filter, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    setParams(next, { replace: true });
  };
  const clearFilters = () => {
    const next = new URLSearchParams(params);
    FILTERS.forEach((key) => next.delete(key));
    setParams(next, { replace: true });
  };
  const hasFilters = FILTERS.some((key) => filter(key) !== '');
  const catalog = useQuery({ queryKey: ['platform-ai-grid-policies'], queryFn: api.listPlatformAiGridPolicies });
  const all = React.useMemo(() => catalog.data ?? [], [catalog.data]);
  const controls = React.useMemo(() => Array.from(new Set(all.flatMap(controlIds))).sort(), [all]);
  const policies = React.useMemo(() => all.filter((item) => {
    const mapped = controlIds(item);
    const searchable = `${item.name} ${item.policyId} ${PROVIDERS[item.provider] ?? item.provider} ${mapped.join(' ')}`.toLowerCase();
    return (!provider || item.provider === provider)
      && (!status || statuses(item).some((value) => value === status))
      && (!severity || item.severity === severity)
      && (!control || mapped.includes(control))
      && searchable.includes(query.trim().toLowerCase());
  }).sort(byAttention), [all, control, provider, query, severity, status]);

  // A selection belongs to the filters it was made under, so an action never reaches a row that is out of sight.
  const [selection, setSelection] = React.useState<{ filters: string; ids: string[] }>({ filters: '', ids: [] });
  const filters = params.toString();
  const selectedIds = new Set(selection.filters === filters ? selection.ids : []);
  const select = (ids: string[]) => setSelection({ filters, ids });
  const selectable = policies.filter((policy) => catalogStatus(policy) !== 'RETIRED');
  const selected = selectable.filter((policy) => selectedIds.has(policy.policyId));
  const running = selected.filter((policy) => !policy.paused);
  const paused = selected.filter((policy) => policy.paused);
  const allSelected = selectable.length > 0 && selected.length === selectable.length;
  const pause = usePolicyPause(() => select([]));

  return (
    <section className="platform-ai-policy-studio">
      <header className="ai-security-hero policies policy-studio-hero">
        <div>
          <span className="ai-security-kicker">Tenant Management / Policies</span>
          <h2>Policy distribution</h2>
          <p>Policies ship with each release. A live policy is on for every tenant; a tenant admin can turn it off for their own workspace, and pausing it here stops it for everyone.</p>
        </div>
      </header>
      {pause.notice}
      <section className="panel policy-catalog-panel">
        <div className="panel-header policy-catalog-header">
          <div><h3>Policy catalog</h3><p className="panel-caption">Each row shows the live version, or the newest version when none is live.</p></div>
          <span className="policy-results-count">{policies.length} of {all.length} policies</span>
        </div>
        <div className="ai-policy-toolbar">
          <FilterPills label="Status" value={status} onChange={(value) => setFilter('status', value)}
            options={STATUSES.map((value) => ({ value, label: `${formatLabel(value)} ${catalog.data ? all.filter((item) => statuses(item).includes(value)).length : '—'}` }))} />
          <FilterPills label="Severity" value={severity} onChange={(value) => setFilter('severity', value)}
            options={SEVERITIES.map((value) => ({ value, label: formatLabel(value) }))} />
        </div>
        <div className="policy-filter-bar" role="group" aria-label="Policy catalog filters">
          <label className="policy-search"><span>Find policy</span><input value={query} onChange={(event) => setFilter('q', event.target.value)} placeholder="Name, ID, provider, or framework control" /></label>
          <label>Provider <select value={provider} onChange={(event) => setFilter('provider', event.target.value)}><option value="">All providers</option>{Object.entries(PROVIDERS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
          <label>Framework control <select value={control} onChange={(event) => setFilter('control', event.target.value)}><option value="">All controls</option>{controls.map((value) => <option key={value}>{value}</option>)}</select></label>
          {hasFilters ? <button type="button" className="btn btn-secondary btn-sm" onClick={clearFilters}>Clear filters</button> : null}
        </div>
        {policies.length === 0 ? (
          <AsyncSection
            state={all.length > 0 ? 'filtered-empty' : catalog.isPending ? 'pending' : catalog.isError ? 'error' : 'empty'}
            loadingLabel="Loading policies…"
            errorMessage="The policy catalog could not be loaded."
            onRetry={() => void catalog.refetch()}
            retrying={catalog.isFetching}
            emptyMessage="No policies are in the catalog."
            filteredEmptyMessage="No policies match the selected filters."
            onClearFilters={clearFilters}
          />
        ) : (
          <>
            <div className="bulk-selection-row" role="group" aria-label="Selected policies">
              <button type="button" className="btn btn-secondary btn-sm" disabled={running.length === 0 || pause.isPending} onClick={() => pause.request(running, true)}>
                Pause{running.length > 0 ? ` ${running.length}` : ''}
              </button>
              <button type="button" className="btn btn-secondary btn-sm" disabled={paused.length === 0 || pause.isPending} onClick={() => pause.request(paused, false)}>
                Resume{paused.length > 0 ? ` ${paused.length}` : ''}
              </button>
              <span className="policy-results-count" role="status">
                {selected.length === 0 ? 'Select policies to pause or resume them.' : `${selected.length} ${selected.length === 1 ? 'policy' : 'policies'} selected`}
              </span>
              {selected.length > 0 ? <button type="button" className="btn btn-ghost btn-sm" onClick={() => select([])}>Clear selection</button> : null}
            </div>
            <div className="table-scroll policy-catalog-table" role="region" aria-label="Policy catalog" tabIndex={0}>
              <table className="data-table policy-catalog-list">
                <thead>
                  <tr>
                    <th>
                      <input type="checkbox" className="ai-policy-select-checkbox" aria-label="Select all listed policies" checked={allSelected} disabled={selectable.length === 0}
                        ref={(element) => { if (element) element.indeterminate = selected.length > 0 && !allSelected; }}
                        onChange={(event) => select(event.target.checked ? selectable.map((policy) => policy.policyId) : [])} />
                    </th>
                    <th>Policy</th><th>Severity</th><th>Status</th><th>Last change</th><th>Applies to</th><th>Framework</th><th>Version</th>
                  </tr>
                </thead>
                <tbody>
                  {policies.map((policy) => {
                    const types = appliesTo(policy);
                    const isSelected = selectedIds.has(policy.policyId);
                    return (
                      <tr key={policy.policyId} className={`policy-catalog-row${isSelected ? ' active' : ''}`}>
                        <td>
                          <input type="checkbox" className="ai-policy-select-checkbox" aria-label={`Select ${policy.name}`} checked={isSelected} disabled={catalogStatus(policy) === 'RETIRED'}
                            onChange={(event) => select(event.target.checked ? [...selectedIds, policy.policyId] : [...selectedIds].filter((id) => id !== policy.policyId))} />
                        </td>
                        <td>
                          <Link to={pathForPlatformPolicyDetail(policy.policyId)} state={{ returnTo: `${location.pathname}${location.search}` }}><strong>{policy.name}</strong></Link>
                          <small>{policy.policyId} · {PROVIDERS[policy.provider] ?? policy.provider}</small>
                        </td>
                        <td><span className={severityClassName(policy.severity)}>{policy.severity}</span></td>
                        <td>
                          <div className="ai-policy-framework-logos">
                            {statuses(policy).map((value) => <span key={value} className={catalogStatusClass(value)}>{formatLabel(value)}</span>)}
                          </div>
                        </td>
                        <td>{policy.changeReason ? <PolicyLastChange policy={policy} /> : '—'}</td>
                        <td title={types.join(', ')}>{types.slice(0, 2).join(', ')}{types.length > 2 ? <small>+{types.length - 2} more</small> : null}</td>
                        <td><FrameworkLogos mappingsJson={JSON.stringify(policy.frameworkMappings)} />{controlIds(policy).length > 0 ? <small>{controlIds(policy).join(', ')}</small> : null}</td>
                        <td>{policy.version}<small>{policy.versionCount} version{policy.versionCount === 1 ? '' : 's'}</small></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
      <PlatformCbomRulesPanel />
      {pause.dialog}
    </section>
  );
}
