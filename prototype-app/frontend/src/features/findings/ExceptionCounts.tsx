import type { HostAssetSummary } from '../inventory/api-types';

type Props = {
  host: Pick<HostAssetSummary, 'openFindingCount' | 'suppressedFindingCount' | 'falsePositiveFindingCount' | 'acceptedRiskFindingCount'>;
  /** `rows` for a detail panel, `inline` for one line under a table cell. */
  layout?: 'rows' | 'inline';
};

function buckets(host: Props['host']): Array<{ key: string; label: string; count: number }> {
  return [
    { key: 'open', label: 'Open', count: host.openFindingCount ?? 0 },
    { key: 'suppressed', label: 'Suppressed', count: host.suppressedFindingCount ?? 0 },
    { key: 'false-positive', label: 'False positive', count: host.falsePositiveFindingCount ?? 0 },
    { key: 'accepted-risk', label: 'Accepted risk', count: host.acceptedRiskFindingCount ?? 0 },
  ];
}

/**
 * A host's findings in four disjoint buckets: open, suppressed (neither a false positive nor an accepted risk), false
 * positive and accepted risk. Counts come from the host summary, so changing the host's owner never moves them.
 */
export function ExceptionCounts({ host, layout = 'rows' }: Props) {
  const rows = buckets(host);
  if (layout === 'inline') {
    const exceptions = rows.filter((row) => row.key !== 'open' && row.count > 0);
    if (exceptions.length === 0) return null;
    return (
      <div className="fpl-cell-sub" aria-label="Exception counts">
        {exceptions.map((row) => `${row.label} ${row.count.toLocaleString()}`).join(' · ')}
      </div>
    );
  }
  return (
    <div className="fd3-kv-table" aria-label="Finding exception counts">
      {rows.map((row) => (
        <div className="fd3-kv-row" key={row.key}>
          <span className="fd3-kv-key">{row.label}</span>
          <span className="fd3-kv-val">{row.count.toLocaleString()}</span>
        </div>
      ))}
    </div>
  );
}
