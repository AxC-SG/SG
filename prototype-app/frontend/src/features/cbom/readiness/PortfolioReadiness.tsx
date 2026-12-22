import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api, type CbomReadinessGroupBy, type PqcState } from '../../../api/client';
import { AsyncSection } from '../../../components/AsyncSection';
import { formatDate, PQC_STATE_LABELS, PQC_STATE_ORDER } from '../labels';
import { ReadinessBar } from './ReadinessParts';

const GROUPS: Array<{ value: CbomReadinessGroupBy; label: string }> = [
  { value: 'department', label: 'Business unit' },
  { value: 'ownerTeam', label: 'Owner team' },
  { value: 'environment', label: 'Environment' },
  { value: 'businessCriticality', label: 'Business criticality' },
];
const FILTER_PARAM: Partial<Record<CbomReadinessGroupBy, string>> = {
  department: 'department', environment: 'environment', businessCriticality: 'criticality',
};
const TREND_DAYS = 180;

/** Readiness by group (mock screen 4): a segmented bar with the counts beside it, linking to the filtered grid. */
export function PortfolioReadiness() {
  const [groupBy, setGroupBy] = React.useState<CbomReadinessGroupBy>('department');
  const portfolio = useQuery({ queryKey: ['cbom', 'portfolio-readiness', groupBy], queryFn: () => api.getCbomPortfolioReadiness(groupBy) });
  const trend = useQuery({ queryKey: ['cbom', 'readiness-trend', TREND_DAYS], queryFn: () => api.getCbomReadinessTrend(TREND_DAYS) });
  const groups = portfolio.data?.groups ?? [];
  const points = trend.data ?? [];

  const link = (group: string) => {
    const param = FILTER_PARAM[groupBy];
    const search = new URLSearchParams({ bomView: 'app-readiness' });
    if (param && group) search.set(param, group);
    return `/inventory/bom-inventory?${search.toString()}`;
  };

  return (
    <>
      <section className="panel" aria-labelledby="cbom-readiness-heatmap-heading">
        <h3 id="cbom-readiness-heatmap-heading">Application PQC readiness by group</h3>
        <label className="panel-caption">Group readiness by{' '}
          <select value={groupBy} onChange={(event) => setGroupBy(event.target.value as CbomReadinessGroupBy)}>
            {GROUPS.map((group) => <option key={group.value} value={group.value}>{group.label}</option>)}
          </select>
        </label>
        <AsyncSection state={portfolio.isPending ? 'pending' : portfolio.isError ? 'error' : groups.length === 0 ? 'empty' : 'ready'}
          loadingLabel="Loading readiness by group…" errorMessage="Readiness by group could not be loaded."
          onRetry={() => void portfolio.refetch()} retryLabel="Retry readiness by group"
          emptyMessage="No application readiness yet.">
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr><th>Group</th><th>Applications</th><th>Readiness</th>
                  {PQC_STATE_ORDER.map((state) => <th key={state}>{PQC_STATE_LABELS[state]}</th>)}<th>HNDL</th><th>Avg. confidence</th></tr>
              </thead>
              <tbody>
                {groups.map((group) => (
                  <tr key={group.group || 'none'}>
                    <td>{FILTER_PARAM[groupBy] && group.group ? <Link to={link(group.group)}>{group.label}</Link> : group.label}</td>
                    <td>{group.applications}</td>
                    <td style={{ minWidth: 160 }}><ReadinessBar states={group.states} /></td>
                    {PQC_STATE_ORDER.map((state) => <td key={state}>{group.states[state as PqcState] ?? 0}</td>)}
                    <td>{group.hndlExposed}</td>
                    <td>{group.averageConfidence}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </AsyncSection>
      </section>

      <section className="panel" aria-labelledby="cbom-readiness-trend-heading">
        <h3 id="cbom-readiness-trend-heading">Readiness burn-down ({TREND_DAYS} days)</h3>
        <AsyncSection state={trend.isPending ? 'pending' : trend.isError ? 'error' : points.length === 0 ? 'empty' : 'ready'}
          loadingLabel="Loading readiness trend…" errorMessage="The readiness trend could not be loaded."
          onRetry={() => void trend.refetch()} retryLabel="Retry readiness trend"
          emptyMessage="Daily readiness snapshots start after the first nightly run.">
          <div className="table-scroll">
            <table className="data-table">
              <caption className="panel-caption">Applications per state from the daily snapshots, newest last.</caption>
              <thead><tr><th>Date</th>{PQC_STATE_ORDER.map((state) => <th key={state}>{PQC_STATE_LABELS[state]}</th>)}<th>HNDL</th></tr></thead>
              <tbody>
                {points.map((point) => (
                  <tr key={point.date}>
                    <td>{formatDate(point.date)}</td>
                    {PQC_STATE_ORDER.map((state) => <td key={state}>{point.states[state as PqcState] ?? 0}</td>)}
                    <td>{point.hndlExposed}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </AsyncSection>
      </section>
    </>
  );
}
