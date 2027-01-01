import type { BomComponentSummaryItem } from '../../api/client';
import { lifecycleValue, type LifecycleValue } from './lifecycle';

const SIGNALS: LifecycleValue[] = ['Deprecated', 'Archived', 'Outdated', 'No recent release'];

/** Official EOL is the headline; the package signals are separate counts below it. Each inventory row counts once, as in the Lifecycle column. */
export function LifecycleCard({ items, selected, onSelect }: { items: BomComponentSummaryItem[]; selected: string[]; onSelect: (value: LifecycleValue) => void }) {
  const counts = new Map<LifecycleValue, number>();
  for (const item of items) {
    const value = lifecycleValue(item);
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  const count = (value: LifecycleValue) => (counts.get(value) ?? 0).toLocaleString();
  return <div className="panel lifecycle-card" role="group" aria-label="Lifecycle">
    <button type="button" className="lifecycle-card-eol" aria-pressed={selected.includes('EOL')} onClick={() => onSelect('EOL')}>
      <span className="panel-caption">Lifecycle</span>
      <span className="lifecycle-card-count">{count('EOL')} <small>EOL</small></span>
      <span className="panel-caption">past end-of-life</span>
    </button>
    <ul>{SIGNALS.map(value => <li key={value}>
      <button type="button" aria-pressed={selected.includes(value)} onClick={() => onSelect(value)}><span>{value}</span> <strong>{count(value)}</strong></button>
    </li>)}</ul>
  </div>;
}
