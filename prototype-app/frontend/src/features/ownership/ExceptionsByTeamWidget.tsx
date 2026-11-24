import { AsyncSection } from '../../components/AsyncSection';
import { ownershipErrorText } from './errors';
import { useOwnershipExceptionsByTeamQuery } from './queries';
import type { OwnershipExceptionType } from './types';

const TYPES: Array<{ value: OwnershipExceptionType; label: string }> = [
  { value: 'DEFERRED', label: 'Deferred' },
  { value: 'FALSE_POSITIVE', label: 'False positive' },
  { value: 'ACCEPTED_RISK', label: 'Accepted risk' }
];

/** Exposure-page risk metric: suppressed findings by their current owner team and exception type. */
export function ExceptionsByTeamWidget() {
  const query = useOwnershipExceptionsByTeamQuery();
  const data = query.data;
  const teams = new Map<string, { name: string; counts: Partial<Record<OwnershipExceptionType, number>> }>();
  for (const row of data?.rows ?? []) {
    const key = row.teamId ?? 'none';
    const entry = teams.get(key) ?? { name: row.teamName ?? 'No owner team', counts: {} };
    entry.counts[row.exceptionType] = (entry.counts[row.exceptionType] ?? 0) + row.count;
    teams.set(key, entry);
  }
  const legacy = data !== undefined && data.authorityState !== 'CANONICAL';
  const state = query.isPending ? 'pending' : query.isError && !data ? 'error' : legacy ? 'unavailable' : teams.size === 0 ? 'empty' : 'ready';
  return (
    <section className="panel" aria-label="Exceptions by team">
      <div className="panel-header">
        <h2>Exceptions by owner team</h2>
        <span className="panel-caption">Suppressed findings grouped by their current owner</span>
      </div>
      <AsyncSection
        state={state}
        loadingLabel="Loading exceptions by team…"
        errorMessage={ownershipErrorText(query.error, 'Exceptions by team could not be loaded.')}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
        unavailableMessage="Available once finding ownership is canonical."
        emptyTitle="No exceptions"
        emptyMessage="No findings are suppressed."
      >
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">Owner team</th>
              {TYPES.map((t) => (
                <th key={t.value} scope="col">{t.label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {[...teams.entries()].map(([key, team]) => (
              <tr key={key}>
                <th scope="row">{team.name}</th>
                {TYPES.map((t) => (
                  <td key={t.value}>{(team.counts[t.value] ?? 0).toLocaleString()}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </AsyncSection>
    </section>
  );
}
