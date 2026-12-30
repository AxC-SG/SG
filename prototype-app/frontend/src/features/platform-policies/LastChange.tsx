import { formatDate } from '../cve-workbench/formatting';

export type PauseChange = { paused: boolean; by: string | null; at: string | null; reason: string };

/** Who last paused or resumed a policy or rule, when and why. */
export function LastChange({ change }: { change: PauseChange }) {
  return (
    <>
      {change.paused ? 'Paused' : 'Resumed'} by {change.by}, {formatDate(change.at ?? undefined)}
      <br /><small>{change.reason}</small>
    </>
  );
}
