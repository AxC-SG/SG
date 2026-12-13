import React from 'react';
import { FindingsScoreSimulator } from './FindingsScoreSimulator';
import {
  findOption,
  MAX_POINTS,
  MAX_SCORE_RULES,
  newCondition,
  NUMERIC_OPERATORS,
  operatorLabel,
  operatorsFor,
  parseRules,
  SCORE_OPTION_GROUPS,
  serializeRules,
  type ScoreCondition,
  type ScoreRule,
} from './model';

type Props = {
  /** The (possibly unsaved) configuration JSON. */
  config: string | undefined;
  /** The server's recommended configuration; Reset is unavailable without it. */
  recommendedConfig?: string;
  canEdit: boolean;
  onChange: (config: string) => void;
  /** Save row and recompute controls, rendered under the rules. */
  actions?: React.ReactNode;
};

const chip: React.CSSProperties = {
  display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', background: 'var(--dp-surface-2)',
  border: '1px solid var(--dp-border)', borderRadius: 4, padding: '4px 10px', width: 'fit-content',
};
const numberInput: React.CSSProperties = {
  width: 64, padding: '2px 5px', border: '1px solid var(--dp-border)', borderRadius: 3,
  background: 'var(--panel-bg, var(--dp-bg))', fontSize: '0.8rem', fontWeight: 600,
};

function optionalNumber(text: string): number | undefined {
  if (text.trim() === '') return undefined;
  const value = Number(text);
  return Number.isNaN(value) ? undefined : value;
}

/**
 * Configurations → Findings Score: the rules that set every finding's Risk. Each rule names one option; its
 * conditions add points (0–10) or set a floor. The highest matching condition of a rule counts, rules add up, and
 * Risk is capped at 10 and raised to the highest matching floor.
 */
export function FindingsScoreSection({ config, recommendedConfig, canEdit, onChange, actions }: Props) {
  const rules = React.useMemo(() => parseRules(config), [config]);
  const used = new Set(rules.map((rule) => `${rule.table}.${rule.column}`));
  const firstFree = SCORE_OPTION_GROUPS.flatMap((g) => g.options.map((o) => `${g.table}.${o.column}`)).find((key) => !used.has(key)) ?? '';
  const [newOption, setNewOption] = React.useState(firstFree);
  const selectedNew = used.has(newOption) ? firstFree : newOption;

  const save = (next: ScoreRule[]) => onChange(serializeRules(next));
  const updateCondition = (ri: number, ci: number, patch: Partial<ScoreCondition>) => save(rules.map((rule, i) => i !== ri ? rule
    : { ...rule, values: rule.values.map((condition, j) => j === ci ? { ...condition, ...patch } : condition) }));
  const removeCondition = (ri: number, ci: number) => save(rules
    .map((rule, i) => i !== ri ? rule : { ...rule, values: rule.values.filter((_, j) => j !== ci) })
    .filter((rule) => rule.values.length > 0));

  const addRule = () => {
    const [table, column] = selectedNew.split('.');
    const option = findOption(table, column);
    if (!option || used.has(selectedNew) || rules.length >= MAX_SCORE_RULES) return;
    save([...rules, { table, column, values: [newCondition(option)] }]);
  };

  return (
    <div className="config-section-body">
      <div className="config-section-intro">
        <p>
          Risk (0–10) on every finding, CVE, AI policy violation, AI exposure and crypto, comes from these rules. Each
          condition adds <strong>points</strong> or sets a <strong>floor</strong>. Within a rule only the highest matching
          condition counts; rules add up and Risk stops at 10. A floor raises Risk to at least that value. A finding that
          does not have a value (for example no AI context) matches no condition. Risk also sets the remediation deadline
          band, and every finding shows the rules that set its Risk.
        </p>
      </div>

      {rules.length === 0 && <div className="notice" style={{ marginBottom: 16 }}>No rules: every finding scores 0.</div>}

      {rules.map((rule, ri) => {
        const option = findOption(rule.table, rule.column);
        const group = SCORE_OPTION_GROUPS.find((g) => g.table === rule.table);
        const label = option?.label ?? `${rule.table}.${rule.column}`;
        const type = option?.type ?? 'string';
        return (
          <div key={`${rule.table}.${rule.column}`} style={{ padding: '8px 0 10px', borderBottom: '1px solid var(--dp-border)' }}>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginBottom: 6 }}>
              <span style={{ fontSize: '0.75rem', color: 'var(--text-2)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>{group?.label ?? rule.table}</span>
              <strong style={{ fontSize: '0.86rem' }}>{label}</strong>
              {option?.hint && <span className="field-hint">{option.hint}</span>}
              {canEdit && (
                <button type="button" className="btn-link" style={{ marginLeft: 'auto', color: 'var(--dp-critical)', fontSize: '0.78rem' }}
                  onClick={() => save(rules.filter((_, i) => i !== ri))} aria-label={`Remove rule ${label}`}>Remove rule</button>
              )}
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {rule.values.map((condition, ci) => {
                const name = `${label} condition ${ci + 1}`;
                return (
                  <div key={ci} style={chip}>
                    {type === 'boolean' ? <span style={{ fontSize: '0.8rem' }}>is</span> : (
                      <select aria-label={`${name} operator`} value={condition.operator} disabled={!canEdit} style={{ margin: 0, fontSize: '0.8rem' }}
                        onChange={(e) => updateCondition(ri, ci, { operator: e.target.value })}>
                        {Array.from(new Set([...operatorsFor(type), condition.operator])).map((op) => <option key={op} value={op}>{operatorLabel(op)}</option>)}
                      </select>
                    )}
                    {type === 'boolean' || type === 'enum' ? (
                      <select aria-label={`${name} value`} value={condition.value} disabled={!canEdit} style={{ margin: 0, fontSize: '0.8rem' }}
                        onChange={(e) => updateCondition(ri, ci, { value: e.target.value })}>
                        {(type === 'boolean' ? ['true', 'false'] : Array.from(new Set([...(option?.values ?? []), condition.value].filter(Boolean)))).map((value) => (
                          <option key={value} value={value}>{type === 'boolean' ? (value === 'true' ? 'Yes' : 'No') : value}</option>
                        ))}
                      </select>
                    ) : (
                      <input aria-label={`${name} value`} type={type === 'numeric' ? 'number' : 'text'} step="any" placeholder="value"
                        value={condition.value} disabled={!canEdit} style={{ width: 110, fontSize: '0.8rem' }}
                        onChange={(e) => updateCondition(ri, ci, { value: e.target.value })} />
                    )}
                    {type === 'numeric' && (condition.operator2 != null ? (
                      <>
                        <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-2)' }}>and</span>
                        <select aria-label={`${name} second operator`} value={condition.operator2} disabled={!canEdit} style={{ margin: 0, fontSize: '0.8rem' }}
                          onChange={(e) => updateCondition(ri, ci, { operator2: e.target.value })}>
                          {NUMERIC_OPERATORS.map((op) => <option key={op} value={op}>{op}</option>)}
                        </select>
                        <input aria-label={`${name} second value`} type="number" step="any" value={condition.value2 ?? ''} disabled={!canEdit}
                          style={{ width: 80, fontSize: '0.8rem' }} onChange={(e) => updateCondition(ri, ci, { value2: e.target.value })} />
                        {canEdit && <button type="button" className="btn-link" style={{ fontSize: '0.75rem' }}
                          onClick={() => updateCondition(ri, ci, { operator2: undefined, value2: undefined })}>Remove bound</button>}
                      </>
                    ) : canEdit && (
                      <button type="button" className="btn-link" style={{ fontSize: '0.75rem' }}
                        onClick={() => updateCondition(ri, ci, { operator2: '<=', value2: '' })}>+ and</button>
                    ))}
                    <label style={{ fontSize: '0.8rem', color: 'var(--text-2)', display: 'flex', alignItems: 'center', gap: 4 }}>
                      Points
                      <input aria-label={`${name} points`} type="number" min={0} max={MAX_POINTS} step={0.5} style={numberInput}
                        value={condition.points ?? ''} disabled={!canEdit}
                        onChange={(e) => updateCondition(ri, ci, { points: optionalNumber(e.target.value) })} />
                    </label>
                    <label style={{ fontSize: '0.8rem', color: 'var(--text-2)', display: 'flex', alignItems: 'center', gap: 4 }}>
                      Floor
                      <input aria-label={`${name} floor`} type="number" min={0} max={MAX_POINTS} step={0.5} style={numberInput}
                        placeholder="none" value={condition.floor ?? ''} disabled={!canEdit}
                        onChange={(e) => updateCondition(ri, ci, { floor: optionalNumber(e.target.value) })} />
                    </label>
                    {canEdit && (
                      <button type="button" className="btn-link" style={{ color: 'var(--dp-critical)', fontSize: '0.78rem' }}
                        onClick={() => removeCondition(ri, ci)} aria-label={`Remove ${name}`}>Remove</button>
                    )}
                  </div>
                );
              })}
              {canEdit && option && (
                <button type="button" className="btn-link" style={{ fontSize: '0.78rem', alignSelf: 'flex-start' }}
                  onClick={() => save(rules.map((r, i) => i === ri ? { ...r, values: [...r.values, newCondition(option)] } : r))}>
                  + condition
                </button>
              )}
            </div>
          </div>
        );
      })}

      {canEdit && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '14px 0 16px', flexWrap: 'wrap' }}>
          <label htmlFor="findings-score-new-option" style={{ fontSize: '0.82rem', color: 'var(--text-2)' }}>Add rule</label>
          <select id="findings-score-new-option" value={selectedNew} style={{ width: 260, margin: 0 }}
            onChange={(e) => setNewOption(e.target.value)} disabled={rules.length >= MAX_SCORE_RULES || !firstFree}>
            {SCORE_OPTION_GROUPS.map((group) => (
              <optgroup key={group.table} label={group.label}>
                {group.options.map((option) => {
                  const key = `${group.table}.${option.column}`;
                  return <option key={key} value={key} disabled={used.has(key)}>{option.label}</option>;
                })}
              </optgroup>
            ))}
          </select>
          <button type="button" className="btn btn-secondary" onClick={addRule}
            disabled={rules.length >= MAX_SCORE_RULES || !selectedNew}>+ Add rule</button>
          <span className="field-hint">{rules.length} of {MAX_SCORE_RULES} rules</span>
          <button type="button" className="btn btn-secondary" style={{ marginLeft: 'auto' }}
            disabled={!recommendedConfig} onClick={() => recommendedConfig && onChange(recommendedConfig)}
            title="Replace these rules with the recommended configuration (not saved until you save)">
            Reset to recommended
          </button>
        </div>
      )}

      {actions}

      <FindingsScoreSimulator rules={rules} />
    </div>
  );
}
