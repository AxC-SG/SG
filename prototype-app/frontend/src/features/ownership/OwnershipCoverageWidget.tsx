import { useState } from 'react';
import { AsyncSection } from '../../components/AsyncSection';
import { StatCard } from '../../components/StatCard';
import { ownershipErrorText } from './errors';
import { useOwnershipCoverageQuery } from './queries';
import type { OwnershipCoverageConsumer } from './types';

const CONSUMERS: Array<{ value: OwnershipCoverageConsumer; label: string }> = [
  { value: 'INVENTORY', label: 'Assets' },
  { value: 'FINDINGS', label: 'Findings' },
  { value: 'CAMPAIGNS', label: 'Campaigns' },
  { value: 'TICKETS', label: 'Tickets' },
  { value: 'AI', label: 'AI inventory' }
];

/**
 * Exposure-page risk metric: how many items have an owner team, by consumer. Unowned, conflict and not-yet-linked are
 * separate counts, so "Unowned" is a real figure rather than the absence of an owner; an unlinked item is not unowned.
 */
export function OwnershipCoverageWidget() {
  const [consumer, setConsumer] = useState<OwnershipCoverageConsumer>('INVENTORY');
  const coverage = useOwnershipCoverageQuery(consumer);
  const data = coverage.data;
  const canonical = data?.authorityState === 'CANONICAL';
  return (
    <section className="panel" aria-label="Ownership coverage">
      <div className="panel-header">
        <h2>Ownership coverage</h2>
        <label className="panel-caption">
          Coverage for{' '}
          <select aria-label="Coverage consumer" value={consumer} onChange={(e) => setConsumer(e.target.value as OwnershipCoverageConsumer)}>
            {CONSUMERS.map((c) => (
              <option key={c.value} value={c.value}>{c.label}</option>
            ))}
          </select>
        </label>
      </div>
      <AsyncSection
        state={coverage.isPending ? 'pending' : coverage.isError && !data ? 'error' : 'ready'}
        loadingLabel="Loading ownership coverage…"
        errorMessage={ownershipErrorText(coverage.error, 'Ownership coverage could not be loaded.')}
        onRetry={() => void coverage.refetch()}
        retrying={coverage.isFetching}
        refreshError={coverage.isError && data ? 'The latest coverage could not be loaded; showing the previous counts.' : undefined}
      >
        {data && (
          <>
            {!canonical && (
              <p className="panel-caption">
                These counts are what the canonical model resolves today. Owners shown elsewhere still come from the legacy model.
              </p>
            )}
            <div className="ownership-stat-grid">
              <StatCard title="Owned" value={data.owned} caption={canonical ? 'Canonical ownership' : 'Not yet authoritative'} />
              <StatCard title="Unowned" value={data.unowned} tone={data.unowned > 0 ? 'warn' : 'neutral'} caption="Resolved, no owner team" />
              <StatCard title="Conflict" value={data.conflict} tone={data.conflict > 0 ? 'critical' : 'neutral'} caption="Competing owners" />
              <StatCard title="Not linked yet" value={data.unlinked} caption="No ownership subject" />
            </div>
          </>
        )}
      </AsyncSection>
    </section>
  );
}
