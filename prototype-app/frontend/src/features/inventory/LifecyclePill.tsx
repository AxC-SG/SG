import { isOfficialLifecycle, type LifecycleValue } from './lifecycle';

/** Official end-of-life values are filled pills. Package signals have a dashed outline, so they never read as an official date. */
export function LifecyclePill({ value, title }: { value: LifecycleValue; title?: string }) {
  if (value === 'Unknown' || value === 'Not applicable') return <span className="panel-caption" title={title}>{value}</span>;
  const style = value === 'EOL' ? 'status-failure' : isOfficialLifecycle(value) ? 'status-suppressed' : 'lifecycle-signal';
  return <span className={`status-pill ${style}`} title={title}>{value}</span>;
}
