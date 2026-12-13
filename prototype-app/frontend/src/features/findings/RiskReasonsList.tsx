import { reasonContribution, reasonLabel } from './riskReasons';
import type { RiskReason } from './types';

type Props = {
  reasons: RiskReason[] | undefined | null;
  /** Shown when no rule matched. */
  emptyText?: string;
};

/**
 * The Findings Score rules that set a finding's Risk, strongest first, as a breakdown list (the same rows the
 * Findings Score simulator uses). Each row names the rule and its points, so nothing depends on the bar alone.
 */
export function RiskReasonsList({ reasons, emptyText = 'No Findings Score rule matched this finding.' }: Props) {
  if (!reasons || reasons.length === 0) {
    return <p className="field-hint" style={{ margin: 0 }}>{emptyText}</p>;
  }
  const max = Math.max(...reasons.map((reason) => reason.points), 0.01);
  return (
    <div className="score-breakdown-list" aria-label="Risk reasons">
      {reasons.map((reason, index) => {
        const width = reason.floor != null && reason.points === 0 ? 100 : Math.min(100, (reason.points / max) * 100);
        return (
          <div key={`${reason.option}-${index}`} className="score-breakdown-row">
            <span className="score-breakdown-label">{reasonLabel(reason)}</span>
            <div className="score-breakdown-bar-bg" aria-hidden="true">
              <div className="score-breakdown-bar-fill" style={{ width: `${width}%`, background: 'var(--dp-accent)' }} />
            </div>
            <span className="score-breakdown-value">{reasonContribution(reason)}</span>
          </div>
        );
      })}
    </div>
  );
}
