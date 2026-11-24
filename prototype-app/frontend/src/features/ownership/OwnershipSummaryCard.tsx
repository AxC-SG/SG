import type { OwnershipSummary } from '../../types/ownership';
import { findingOwnershipStatus } from './resolvedOwnership';

/**
 * Compact ownership summary for an asset, finding or CVE workbench. A row whose domain has not switched shows its legacy
 * owner under "Pending migration" and is never reported as Unowned; a canonical row shows its resolved status and team.
 */
export function OwnershipSummaryCard({ summary, showPendingMigration = true }: { summary: OwnershipSummary; showPendingMigration?: boolean }) {
  const status = findingOwnershipStatus(summary);
  const pending = summary.authorityState !== 'CANONICAL';
  const owner = summary.ownerTeam ?? (pending ? summary.displayName : undefined);
  return (
    <section className="detail-panel" aria-label="Ownership">
      <div className="panel-header">
        <h3>Ownership</h3>
        {(!pending || showPendingMigration) && <span className={status.className}>{status.label}</span>}
      </div>
      <dl className="detail-list">
        <div>
          <dt>{pending ? 'Legacy owner' : 'Owner team'}</dt>
          <dd>{owner || (pending ? 'Not recorded' : 'No owner team')}</dd>
        </div>
        {pending && showPendingMigration && (
          <div><dt>Status</dt><dd>Ownership for this record is still on the legacy model and will move to canonical teams at cutover.</dd></div>
        )}
        {summary.assignedTo && <div><dt>Assigned to</dt><dd>{summary.assignedTo}</dd></div>}
        {summary.department && <div><dt>Department</dt><dd>{summary.department}</dd></div>}
        {summary.supportGroup && <div><dt>Support group</dt><dd>{summary.supportGroup}</dd></div>}
        {summary.sourceSystem && <div><dt>Source</dt><dd>{summary.sourceSystem}</dd></div>}
        {summary.stale === 'true' && <div><dt>Freshness</dt><dd>Refreshing — this result may be out of date.</dd></div>}
      </dl>
    </section>
  );
}
