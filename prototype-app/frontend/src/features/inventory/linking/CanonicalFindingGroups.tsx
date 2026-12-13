import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { pathForFindingDetail } from '../../../app/routes';
import { AsyncSection } from '../../../components/AsyncSection';
import { Pager, ResultScope } from '../../../components/QueueControls';
import { formatTimestamp } from '../../../lib/time';
import { canonicalAssetsApi } from './api';
import type { CanonicalOwner, FindingGroup } from './types';

const PAGE_SIZE = 50;
const SEVERITIES = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

function ownerLabel(owner: CanonicalOwner | null): string {
  if (!owner) return '—';
  if (owner.status === 'OWNED') return owner.teamName ?? 'Owned';
  return owner.status === 'CONFLICT' ? `Conflict (${owner.conflictingTeamIds.length} teams)` : 'Unowned';
}

function GroupRow({ group, showOwner }: { group: FindingGroup; showOwner: boolean }) {
  return (
    <tr>
      <td>{group.assetName ?? '—'}</td>
      <td className="mono">{group.externalId}</td>
      <td>{group.severity ?? '—'}</td>
      <td>
        {group.sourceFindingCount}
        {group.sourceAssetCount > 1 && <span className="panel-caption"> from {group.sourceAssetCount} sources</span>}
        <div className="panel-caption">
          {group.displayIds.map((displayId, index) => (
            <React.Fragment key={displayId}>
              {index > 0 && ', '}
              <Link to={pathForFindingDetail(displayId)}>{displayId}</Link>
            </React.Fragment>
          ))}
        </div>
      </td>
      <td>{formatTimestamp(group.firstSeenAt)}</td>
      <td>
        {group.dueAt ? formatTimestamp(group.dueAt) : group.latestDueAt ? `Per source, latest ${formatTimestamp(group.latestDueAt)}` : '—'}
        {group.slaBreached && <span className="status-pill status-danger"> Breached</span>}
      </td>
      {showOwner && <td>{ownerLabel(group.owner)}</td>}
      <td>{group.tickets.length ? group.tickets.map((ticket) => ticket.split(':').slice(1).join(':')).join(', ') : '—'}</td>
    </tr>
  );
}

/**
 * Findings grouped by real host and vulnerability (FINDINGS_GROUPING, decision D-1): one row per machine and problem,
 * with the source findings it holds. Source findings are unchanged and open from each row.
 */
export function CanonicalFindingGroups(): React.ReactElement {
  const [page, setPage] = React.useState(0);
  const [severity, setSeverity] = React.useState('');
  const groupsQuery = useQuery({
    queryKey: ['inventory', 'canonical-asset', 'finding-groups', severity, page],
    queryFn: () => canonicalAssetsApi.findingGroups({ status: 'OPEN', severity: severity || undefined, page, size: PAGE_SIZE })
  });
  const data = groupsQuery.data;
  const state = groupsQuery.isPending ? 'pending' : groupsQuery.isError ? 'error'
    : data && data.items.length === 0 ? (severity ? 'filtered-empty' : 'empty') : 'ready';
  const totalPages = data ? Math.ceil(data.total / PAGE_SIZE) : 0;
  const showOwner = Boolean(data?.ownershipCanonical);

  return (
    <section className="panel inv-finding-groups" aria-label="Findings by host">
      <div className="form-grid">
        <label>
          <span>Severity</span>
          <select value={severity} onChange={(event) => { setSeverity(event.target.value); setPage(0); }} aria-label="Severity">
            {SEVERITIES.map((value) => <option key={value} value={value}>{value ? value.charAt(0) + value.slice(1).toLowerCase() : 'Any'}</option>)}
          </select>
        </label>
      </div>
      {data && state === 'ready' && (
        <p className="panel-caption">
          {data.total.toLocaleString()} host and vulnerability groups from {data.sourceFindings.toLocaleString()} open source findings.
          {data.slaCanonical ? ' One SLA clock per group, from its earliest first-seen.' : ' SLA dates are per source finding.'}
        </p>
      )}
      {state !== 'ready' ? (
        <AsyncSection
          state={state}
          loadingLabel="Loading grouped findings…"
          emptyMessage="No open vulnerability findings."
          filteredEmptyMessage="No open findings at this severity."
          onClearFilters={() => setSeverity('')}
          errorMessage="Grouped findings are unavailable right now."
          onRetry={() => void groupsQuery.refetch()}
          retryLabel="Retry grouped findings"
          retrying={groupsQuery.isFetching}
        />
      ) : (
        <>
          <ResultScope offset={page * PAGE_SIZE} count={data?.items.length ?? 0} total={data?.total ?? 0} noun="group" filtered={Boolean(severity)} />
          <div className="table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Vulnerability</th>
                  <th>Severity</th>
                  <th>Source findings</th>
                  <th>First seen</th>
                  <th>Due</th>
                  {showOwner && <th>Owner</th>}
                  <th>Ticket</th>
                </tr>
              </thead>
              <tbody>
                {(data?.items ?? []).map((group) => (
                  <GroupRow key={`${group.canonicalAssetId ?? group.findingIds[0]}-${group.vulnerabilityId}`} group={group} showOwner={showOwner} />
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {totalPages > 1 && (
        <Pager page={page} totalPages={totalPages} onPrevious={() => setPage(page - 1)} onNext={() => setPage(page + 1)}
               disabled={groupsQuery.isFetching} label="Grouped finding pages" />
      )}
    </section>
  );
}
