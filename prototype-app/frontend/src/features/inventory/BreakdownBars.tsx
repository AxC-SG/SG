import React from 'react';

export type BreakdownTone = 'critical' | 'warning' | 'success' | 'unknown';
export type BreakdownRow = { key: string; label: string; count: number; tone?: BreakdownTone };

const COLLAPSED_ROWS = 6;

/** Share of the total as text. A small, nonzero share never reads as 0%. */
function share(count: number, total: number): string {
  if (total <= 0) return '0%';
  const percent = count / total * 100;
  return percent > 0 && percent < 1 ? '<1%' : `${Math.round(percent)}%`;
}

/**
 * The bar list every BOM Components breakdown and cryptography report uses. A bar is always the share of `total`
 * printed beside it, so bars compare across cards. Long lists collapse behind "Show all" instead of scrolling.
 */
export function BreakdownBars({ rows, total, unit, activeKey, onSelect, labelPrefix = '', emptyText = 'No data in this scope.' }: {
  rows: BreakdownRow[]; total: number; unit: string; activeKey?: string | null; onSelect: (key: string) => void;
  labelPrefix?: string; emptyText?: string;
}) {
  const [showAll, setShowAll] = React.useState(false);
  if (rows.length === 0) return <p className="panel-caption">{emptyText}</p>;
  // A selected row stays visible when the list is collapsed.
  const visible = showAll ? rows : rows.filter((row, index) => index < COLLAPSED_ROWS || row.key === activeKey);
  return <div className="inventory-bars">
    {visible.map(row => <button type="button" key={row.key} className="inventory-bar" aria-pressed={activeKey === row.key}
      aria-label={`${labelPrefix}${row.label}: ${row.count} ${row.count === 1 ? unit : `${unit}s`}`} onClick={() => onSelect(row.key)}>
      <span className="inventory-bar-label">
        <span className="inventory-bar-name">
          {row.tone && <span className={`inventory-bar-dot inventory-bar-dot--${row.tone}`} aria-hidden="true" />}
          <span>{row.label}</span>
        </span>
        <span className="inventory-bar-value"><strong>{row.count.toLocaleString()}</strong><span>{share(row.count, total)}</span></span>
      </span>
      <span className="inventory-bar-track" aria-hidden="true"><span style={{ width: `${Math.min(100, row.count / Math.max(1, total) * 100)}%` }} /></span>
    </button>)}
    {rows.length > COLLAPSED_ROWS && <button type="button" className="btn-link inventory-bars-more" aria-expanded={showAll}
      onClick={() => setShowAll(!showAll)}>{showAll ? 'Show fewer' : `Show all ${rows.length}`}</button>}
  </div>;
}
