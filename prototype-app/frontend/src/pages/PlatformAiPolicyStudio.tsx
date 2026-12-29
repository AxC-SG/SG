import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import { AsyncSection } from '../components/AsyncSection';
import { FrameworkLogos } from '../features/ai-security/FrameworkLogos';
import { catalogStatus, catalogStatusClass, type CatalogStatus } from '../features/ai-security/catalogStatus';
import { PlatformCbomRulesPanel } from '../features/cbom/PlatformCbomRulesPanel';
import { formatLabel } from '../features/cve-workbench/formatting';
import { pathForPlatformPolicyDetail } from '../app/routes';
import type { AiGridCatalogPolicy } from '../features/ai-security/types';

const STATUSES: CatalogStatus[] = ['LIVE', 'PAUSED', 'DRAFT', 'RETIRED'];

function controlIds(policy: AiGridCatalogPolicy): string[] {
  return (policy.frameworkMappings as Array<{ controlId?: string }>).flatMap((mapping) => mapping.controlId ? [mapping.controlId] : []);
}

function labels(values: string[]): string {
  return values.length ? values.map(formatLabel).join(', ') : '—';
}

export function PlatformAiPolicyStudio() {
  const [provider, setProvider] = React.useState('ALL');
  const [status, setStatus] = React.useState('ALL');
  const [control, setControl] = React.useState('ALL');
  const [query, setQuery] = React.useState('');
  const catalog = useQuery({ queryKey: ['platform-ai-grid-policies'], queryFn: api.listPlatformAiGridPolicies });
  const all = React.useMemo(() => catalog.data ?? [], [catalog.data]);
  const controls = React.useMemo(() => Array.from(new Set(all.flatMap(controlIds))).sort(), [all]);
  const policies = React.useMemo(() => all.filter((item) => {
    const mapped = controlIds(item);
    const searchable = `${item.name} ${item.policyId} ${item.provider} ${mapped.join(' ')}`.toLowerCase();
    return (provider === 'ALL' || item.provider === provider)
      && (status === 'ALL' || catalogStatus(item) === status)
      && (control === 'ALL' || mapped.includes(control))
      && searchable.includes(query.trim().toLowerCase());
  }), [all, control, provider, query, status]);
  const hasFilters = provider !== 'ALL' || status !== 'ALL' || control !== 'ALL' || query.trim() !== '';
  const clearFilters = () => { setProvider('ALL'); setStatus('ALL'); setControl('ALL'); setQuery(''); };
  const count = (value: CatalogStatus) => catalog.data ? all.filter((item) => catalogStatus(item) === value).length : '—';

  return (
    <section className="platform-ai-policy-studio">
      <header className="ai-security-hero policies policy-studio-hero">
        <div>
          <span className="ai-security-kicker">Tenant Management / Policies</span>
          <h2>Policy distribution</h2>
          <p>Policies ship with each release and are on for every tenant. A tenant admin can turn one off for their own workspace; pausing one here stops it for everyone.</p>
        </div>
      </header>
      <section className="summary-strip policy-shipping-summary" aria-label="Catalog summary">
        <span><strong>{count('LIVE')}</strong> live</span>
        <span><strong>{count('PAUSED')}</strong> paused</span>
        <span><strong>{count('DRAFT')}</strong> not live yet</span>
        <span><strong>{count('RETIRED')}</strong> retired</span>
      </section>
      <section className="panel policy-catalog-panel">
        <div className="panel-header policy-catalog-header">
          <div><h3>Policy catalog</h3><p className="panel-caption">Each row shows the live version, or the newest version when none is live.</p></div>
          <span className="policy-results-count">{policies.length} of {all.length} policies</span>
        </div>
        <div className="policy-filter-bar" aria-label="Policy catalog filters">
          <label className="policy-search"><span>Find policy</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Name, ID, provider, or framework control" /></label>
          <label>Provider <select value={provider} onChange={(event) => setProvider(event.target.value)}><option value="ALL">All providers</option><option value="AWS">AWS</option><option value="AZURE">Azure</option><option value="MULTI_CLOUD">Multi-cloud</option></select></label>
          <label>Status <select value={status} onChange={(event) => setStatus(event.target.value)}><option value="ALL">All statuses</option>{STATUSES.map((value) => <option key={value} value={value}>{formatLabel(value)}</option>)}</select></label>
          <label>Framework control <select value={control} onChange={(event) => setControl(event.target.value)}><option value="ALL">All controls</option>{controls.map((value) => <option key={value}>{value}</option>)}</select></label>
          {hasFilters ? <button type="button" className="btn btn-secondary btn-sm" onClick={clearFilters}>Clear filters</button> : null}
        </div>
        {all.length === 0 ? (
          <AsyncSection
            state={catalog.isPending ? 'pending' : catalog.isError ? 'error' : 'empty'}
            loadingLabel="Loading policies…"
            errorMessage="The policy catalog could not be loaded."
            onRetry={() => void catalog.refetch()}
            retrying={catalog.isFetching}
            emptyMessage="No policies are in the catalog."
          />
        ) : (
          <div className="table-scroll policy-catalog-table" role="region" aria-label="Policy catalog" tabIndex={0}>
            <table className="data-table">
              <thead><tr><th>Policy</th><th>Status</th><th>Version</th><th>Applicability</th><th>Native types</th><th>Framework mapping</th><th><span className="ui2-sr-only">Actions</span></th></tr></thead>
              <tbody>
                {policies.length === 0 ? (
                  <tr><td colSpan={7} className="policy-empty-cell">No policies match the selected filters. <button type="button" className="btn btn-secondary btn-sm" onClick={clearFilters}>Clear filters</button></td></tr>
                ) : policies.map((policy) => {
                  const state = catalogStatus(policy);
                  return (
                    <tr key={policy.policyId} className="policy-catalog-row">
                      <td><strong>{policy.name}</strong><br /><small>{policy.policyId} · {formatLabel(policy.provider)} · {formatLabel(policy.severity)}</small></td>
                      <td><span className={catalogStatusClass(state)}>{formatLabel(state)}</span></td>
                      <td>{policy.version}<br /><small>{policy.versionCount} version{policy.versionCount === 1 ? '' : 's'}</small></td>
                      <td>{labels(policy.artifactTypes)}</td>
                      <td>{labels(policy.nativeKinds)}</td>
                      <td><FrameworkLogos mappingsJson={JSON.stringify(policy.frameworkMappings)} /></td>
                      <td><Link className="btn btn-secondary btn-sm" aria-label={`Open policy: ${policy.name}`} to={pathForPlatformPolicyDetail(policy.policyId)}>Open policy</Link></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <PlatformCbomRulesPanel />
    </section>
  );
}
