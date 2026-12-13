import React from 'react';
import { SegmentedControl } from '../../../components/SegmentedControl';
import { RiskReasonsList } from '../../findings/RiskReasonsList';
import { riskScoreColor, riskScoreLabel } from '../../../lib/riskScoring';
import {
  findOption,
  SAMPLE_FINDINGS,
  scoreRules,
  type SampleKey,
  type ScoreOption,
  type ScoreRule,
} from './model';

type Props = { rules: ScoreRule[] };

const SAMPLE_OPTIONS: Array<{ value: SampleKey; label: string }> = [
  { value: 'cve', label: SAMPLE_FINDINGS.cve.label },
  { value: 'ai', label: SAMPLE_FINDINGS.ai.label },
];

/** Text form of a sample value for an input; '' is unknown. */
function toText(value: unknown): string {
  if (value == null) return '';
  if (Array.isArray(value)) return value.join(', ');
  return String(value);
}

/** Input text back to an attribute value of the option's type; '' is unknown (absent). */
function fromText(option: ScoreOption, text: string): unknown {
  if (text.trim() === '') return undefined;
  if (option.type === 'boolean') return text === 'true';
  if (option.type === 'numeric') return Number(text);
  if (option.type === 'list') return text.split(',').map((item) => item.trim()).filter(Boolean);
  return text;
}

/**
 * Live preview of the unsaved configuration against a sample CVE finding and a sample AI finding: Risk and the rules
 * that set it, scored by the same model as the server. Values can be changed; an empty value is unknown.
 */
export function FindingsScoreSimulator({ rules }: Props) {
  const [sample, setSample] = React.useState<SampleKey>('cve');
  const [overrides, setOverrides] = React.useState<Record<SampleKey, Record<string, unknown>>>({ cve: {}, ai: {} });

  const attributes = React.useMemo(() => {
    const merged: Record<string, unknown> = { ...SAMPLE_FINDINGS[sample].attributes };
    for (const [key, value] of Object.entries(overrides[sample])) {
      if (value === undefined) delete merged[key];
      else merged[key] = value;
    }
    return merged;
  }, [overrides, sample]);

  const result = React.useMemo(() => scoreRules(rules, attributes), [rules, attributes]);
  const color = riskScoreColor(result.score);

  const setValue = (key: string, value: unknown) => {
    setOverrides((current) => ({ ...current, [sample]: { ...current[sample], [key]: value } }));
  };

  const inputs = rules
    .map((rule) => ({ key: `${rule.table}.${rule.column}`, option: findOption(rule.table, rule.column) }))
    .filter((entry): entry is { key: string; option: ScoreOption } => entry.option != null)
    .filter((entry, index, all) => all.findIndex((other) => other.key === entry.key) === index);

  return (
    <div className="score-sim" style={{ marginTop: 20 }}>
      <div className="score-sim-header">Simulator: Risk of a sample finding under these rules (including unsaved changes)</div>
      <div style={{ padding: '10px 14px 0' }}>
        <SegmentedControl options={SAMPLE_OPTIONS} value={sample} onChange={setSample} ariaLabel="Sample finding" />
        <p className="field-hint" style={{ margin: '8px 0 0' }}>
          {SAMPLE_FINDINGS[sample].description} Clear a value to treat it as unknown: unknown values match no rule.
        </p>
      </div>
      <div className="score-sim-body">
        <div className="score-sim-inputs">
          {inputs.length === 0 && <p className="field-hint">Add a rule to see how it scores.</p>}
          {inputs.map(({ key, option }) => {
            const id = `findings-score-sim-${key.replace('.', '-')}`;
            const current = toText(attributes[key]);
            return (
              <div key={key} className="score-sim-input-row">
                <label htmlFor={id}>{option.label}</label>
                {option.type === 'boolean' || option.type === 'enum' ? (
                  <select id={id} value={current} onChange={(e) => setValue(key, fromText(option, e.target.value))}>
                    <option value="">Unknown</option>
                    {(option.type === 'boolean' ? ['true', 'false'] : option.values ?? []).map((value) => (
                      <option key={value} value={value}>{option.type === 'boolean' ? (value === 'true' ? 'Yes' : 'No') : value}</option>
                    ))}
                  </select>
                ) : (
                  <input
                    id={id}
                    type={option.type === 'numeric' ? 'number' : 'text'}
                    step="any"
                    placeholder="Unknown"
                    value={current}
                    onChange={(e) => setValue(key, fromText(option, e.target.value))}
                  />
                )}
              </div>
            );
          })}
        </div>
        <div className="score-sim-result">
          <div
            className="score-sim-badge"
            style={{ background: `color-mix(in srgb, ${color} 12%, var(--dp-surface-2))`, border: `1px solid color-mix(in srgb, ${color} 30%, var(--dp-border))` }}
          >
            <div>
              <div className="score-sim-badge-number" style={{ color }} data-testid="findings-score-sim-score">{result.score.toFixed(1)}</div>
              <div className="score-sim-badge-label" style={{ color }}>Risk: {riskScoreLabel(result.score)}</div>
            </div>
          </div>
          <RiskReasonsList reasons={result.reasons} emptyText="No rule matches this sample." />
        </div>
      </div>
    </div>
  );
}
