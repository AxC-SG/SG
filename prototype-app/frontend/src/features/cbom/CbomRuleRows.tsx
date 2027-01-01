import React from 'react';
import type { CbomRuleConfiguration, FrameworkRuleResult } from '../../api/client';
import { severityClassName } from '../cve-workbench/formatting';
import { PolicySwitch } from '../policies/PolicyControls';
import { titleCase } from './labels';

const FRAMEWORK_RESULTS: Record<FrameworkRuleResult, string> = {
  ACCEPTED: 'Accepted', NOT_ACCEPTED: 'Not accepted', CONDITIONAL: 'Depends on use', UNKNOWN: 'Unknown', NOT_COVERED: 'Not covered',
};

/** One rule, and under it, when opened, what it checks and how to fix what it finds. */
export function CbomRuleRows({ rule, on, disabled, selected, onSelected, onSwitch }: {
  rule: CbomRuleConfiguration['rules'][number];
  on: boolean;
  disabled: boolean;
  selected: boolean;
  onSelected: (checked: boolean) => void;
  onSwitch: (enabled: boolean) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const detailsId = React.useId();
  const name = rule.title ?? rule.id;
  const frameworks = rule.frameworks ?? [];
  return (
    <>
      {/* Row click is a pointer shortcut; the rule name is the real, keyboard-reachable button. */}
      <tr onClick={() => setOpen(!open)}>
        <td onClick={(event) => event.stopPropagation()}>
          <input className="ai-policy-select-checkbox" type="checkbox" checked={selected} disabled={disabled}
            onChange={(event) => onSelected(event.target.checked)} aria-label={`Select ${name}`} />
        </td>
        <td>
          <button type="button" className="policy-row-toggle" aria-expanded={open} aria-controls={open ? detailsId : undefined}
            onClick={(event) => { event.stopPropagation(); setOpen(!open); }}>{name}</button>
          <div className="panel-caption mono">{rule.id} v{rule.version}</div>
          {rule.paused ? <span className="ai-policy-capability-flag">· Paused by the platform</span> : null}
        </td>
        <td>{rule.severity ? <span className={severityClassName(rule.severity)}>{rule.severity}</span> : '—'}</td>
        <td>
          <div className="ai-policy-framework-list">
            {frameworks.map((framework) => <span key={framework.frameworkId}><strong>{framework.name}</strong> {FRAMEWORK_RESULTS[framework.result]}</span>)}
            {frameworks.length === 0 ? <small>—</small> : null}
          </div>
        </td>
        <td><strong>{rule.openFindings}</strong></td>
        <td>{rule.category === 'PQC' ? 'PQC' : titleCase(rule.category)}</td>
        <td><PolicySwitch label={`${name} enabled`} checked={on} disabled={disabled} onChange={onSwitch} /></td>
      </tr>
      {open ? (
        <tr id={detailsId} className="policy-row-details">
          <td colSpan={7}>
            <dl>
              <div><dt>When it fires</dt><dd>{rule.condition ?? '—'}</dd></div>
              <div><dt>Recommended fix</dt><dd>{rule.recommendation ?? '—'}</dd></div>
              {frameworks.map((framework) => (
                <div key={framework.frameworkId}>
                  <dt>{framework.title}</dt>
                  <dd>{FRAMEWORK_RESULTS[framework.result]}{framework.reason ? `: ${framework.reason}` : ''}</dd>
                </div>
              ))}
            </dl>
          </td>
        </tr>
      ) : null}
    </>
  );
}
