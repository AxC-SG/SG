import React from 'react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api, type CbomReadinessFilter, type PqcState } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { StatCard } from '../../components/StatCard';
import { ApplicationPqcTab } from './ApplicationPqcTab';
import { formatDate, PQC_STATE_LABELS, PQC_STATE_ORDER } from './labels';
import { readinessCsv } from './readiness/readinessCsv';
import { ConfidenceMeter, HndlTag, LibraryStatusCell, PqcStatePill } from './readiness/ReadinessParts';

type FilterKey = 'state' | 'department' | 'environment' | 'criticality' | 'q' | 'hndl';
const PAGE_SIZE = 50;

function filterFrom(params: URLSearchParams): CbomReadinessFilter {
  return {
    state: (params.get('state') ?? '') as PqcState | '',
    department: params.get('department') ?? '',
    environment: params.get('environment') ?? '',
    criticality: params.get('criticality') ?? '',
    q: params.get('q') ?? '',
    hndl: params.get('hndl') === 'true' ? true : undefined,
  };
}

/** Application PQC readiness (mock screen 2): profile, counts per state, filters, and the worst-first grid. */
export function ApplicationReadinessPanel({ canChangeProfile }: { canChangeProfile: boolean }) {
  const [params, setParams] = useSearchParams();
  const filter = filterFrom(params);
  const selected = params.get('pqcApp');
  const [search, setSearch] = React.useState(filter.q ?? '');

  const setFilter = (key: FilterKey | 'pqcApp', value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    setParams(next, { replace: true });
  };

  const profileQuery = useQuery({ queryKey: ['cbom', 'policy-profile'], queryFn: () => api.getCbomPolicyProfile() });
  const summaryQuery = useQuery({ queryKey: ['cbom', 'readiness-summary', filter], queryFn: () => api.getCbomApplicationSummary(filter) });
  const listQuery = useInfiniteQuery({
    queryKey: ['cbom', 'readiness', filter],
    queryFn: ({ pageParam }) => api.getCbomApplications(filter, pageParam, PAGE_SIZE),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor,
  });
  const rows = listQuery.data?.pages.flatMap((page) => page.items) ?? [];

  if (selected) {
    return (
      <div className="cbom-overview">
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setFilter('pqcApp', '')}>Back to application readiness</button>
        <ApplicationPqcTab assetId={selected} />
      </div>
    );
  }

  const exportCsv = () => {
    const blob = new Blob([readinessCsv(rows)], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'application-pqc-readiness.csv';
    link.click();
    URL.revokeObjectURL(url);
  };

  const summary = summaryQuery.data;
  const profile = profileQuery.data;
  const state = listQuery.isPending ? 'pending' : listQuery.isError && rows.length === 0 ? 'error' : rows.length === 0 ? 'empty' : 'ready';

  return (
    <div className="cbom-overview">
      {profile && (
        <div className="panel-caption">
          Assessed against <strong>{profile.effective.name}</strong> (version {profile.profileVersion}).{' '}
          {canChangeProfile && <Link to="/connect/sources?connectSource=bom-management">Change profile</Link>}
        </div>
      )}
      {summary && (
        <div className="cbom-stat-grid">
          {PQC_STATE_ORDER.map((key) => (
            <StatCard key={key} title={PQC_STATE_LABELS[key]} value={summary.states[key] ?? 0}
              tone={key === 'QUANTUM_VULNERABLE' && (summary.states[key] ?? 0) > 0 ? 'critical' : 'neutral'}
              caption={key === 'QUANTUM_VULNERABLE' ? `${summary.hndlExposed} exposed to harvest now, decrypt later` : `of ${summary.applications} applications`} />
          ))}
        </div>
      )}

      <form className="cbom-filter-bar" role="search" aria-label="Filter application readiness"
        onSubmit={(event) => { event.preventDefault(); setFilter('q', search.trim()); }}>
        <label>Search
          <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Application name or identifier" />
        </label>
        <label>Readiness
          <select value={filter.state} onChange={(event) => setFilter('state', event.target.value)}>
            <option value="">All states</option>
            {PQC_STATE_ORDER.map((key) => <option key={key} value={key}>{PQC_STATE_LABELS[key]}</option>)}
          </select>
        </label>
        <label>Criticality
          <select value={filter.criticality} onChange={(event) => setFilter('criticality', event.target.value)}>
            <option value="">Any</option>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((value) => <option key={value} value={value}>{value.charAt(0) + value.slice(1).toLowerCase()}</option>)}
          </select>
        </label>
        <label>Department
          <input value={filter.department} onChange={(event) => setFilter('department', event.target.value)} />
        </label>
        <label>Environment
          <input value={filter.environment} onChange={(event) => setFilter('environment', event.target.value)} />
        </label>
        <label>
          <input type="checkbox" checked={filter.hndl === true} onChange={(event) => setFilter('hndl', event.target.checked ? 'true' : '')} />
          {' '}HNDL exposed only
        </label>
        <button type="submit" className="btn btn-secondary btn-sm">Search</button>
        <button type="button" className="btn btn-ghost btn-sm" onClick={exportCsv} disabled={rows.length === 0}>Export CSV</button>
      </form>

      <AsyncSection state={state} loadingLabel="Loading application readiness…" errorMessage="Application readiness could not be loaded."
        onRetry={() => void listQuery.refetch()} retryLabel="Retry application readiness" retrying={listQuery.isFetching}
        emptyMessage="No application matches. Readiness appears after an application's first CBOM or SBOM is ingested, and nightly for the rest.">
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Application</th><th>Crit.</th><th>Owner</th><th>Readiness</th><th>Conf.</th>
                <th>Key exchange vulnerable</th><th>Signatures vulnerable</th><th>PQC libs</th><th>Deadline</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.assetId}>
                  <td>
                    <button type="button" className="btn-link" onClick={() => setFilter('pqcApp', row.assetId)}>{row.name}</button>
                    <div className="panel-caption">{row.identifier}</div>
                  </td>
                  <td>{row.criticality ?? '—'}</td>
                  <td>{row.ownerTeamName ?? 'Unowned'}</td>
                  <td><PqcStatePill state={row.state} /></td>
                  <td><ConfidenceMeter confidence={row.confidence} /></td>
                  <td>{row.vulnerableKeyEstablishment} <HndlTag exposed={row.hndlExposed} /></td>
                  <td>{row.vulnerableSignature}</td>
                  <td><LibraryStatusCell status={row.libraryStatus} /></td>
                  <td>{row.state === 'NO_CRYPTO_EVIDENCE' ? 'Request CBOM' : formatDate(row.nextDeadline)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {listQuery.hasNextPage && (
          <button type="button" className="btn btn-secondary btn-sm" disabled={listQuery.isFetchingNextPage}
            onClick={() => void listQuery.fetchNextPage()}>
            {listQuery.isFetchingNextPage ? 'Loading…' : 'Load more'}
          </button>
        )}
      </AsyncSection>
    </div>
  );
}
