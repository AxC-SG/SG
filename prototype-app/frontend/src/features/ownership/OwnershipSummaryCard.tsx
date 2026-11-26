import type { OwnershipSummary } from '../../types/ownership';
import { findingOwnershipStatus } from './resolvedOwnership';

/** Compact ownership summary for an asset, finding or CVE workbench: the resolved status and owner team. */
export function OwnershipSummaryCard({ summary }: { summary: OwnershipSummary }) {
  const status = findingOwnershipStatus(summary);
  return (
    <section className="ownership-summary-card" aria-label="Ownership">
      <div className="panel-header">
        <h2>Ownership</h2>
        <span className={status.className}>{status.label}</span>
      </div>
      <dl>
        <div>
          <dt>Owner team</dt>
          <dd>{summary.ownerTeam || 'No owner team'}</dd>
        </div>
        {summary.assignedTo && <div><dt>Assigned to</dt><dd>{summary.assignedTo}</dd></div>}
        {summary.department && <div><dt>Department</dt><dd>{summary.department}</dd></div>}
        {summary.supportGroup && <div><dt>Support group</dt><dd>{summary.supportGroup}</dd></div>}
        {summary.sourceSystem && <div><dt>Source</dt><dd>{summary.sourceSystem}</dd></div>}
        {summary.stale === 'true' && <div><dt>Freshness</dt><dd>Refreshing — this result may be out of date.</dd></div>}
      </dl>
    </section>
  );
}
