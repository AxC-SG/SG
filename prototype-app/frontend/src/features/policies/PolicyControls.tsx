import React from 'react';
import { formatLabel } from '../cve-workbench/formatting';

// What the tenant policy pages (AI Policies, CBOM & PQC Policies) have in common. Both build on these so they look and
// behave the same; change them here, not in one page.

/** The page's introduction. The title is already in the top bar, so it is not repeated here. */
export function PolicyHero({ children }: { children: React.ReactNode }) {
  return (
    <section className="ai-security-hero policies">
      <div>
        <span className="ai-security-kicker">Built-in, versioned controls</span>
        <p>{children}</p>
      </div>
    </section>
  );
}

export function PolicyInsightCard({ label, value, detail, tone }: {
  label: string;
  value: string;
  detail: string;
  tone: 'accent' | 'positive' | 'warn' | 'critical';
}) {
  return (
    <article className={`ai-policy-insight-card ai-policy-insight-card-${tone}`}>
      <span className="ai-policy-insight-label">{label}</span>
      <strong className="ai-policy-insight-value">{value}</strong>
      <span className="ai-policy-insight-detail">{detail}</span>
    </article>
  );
}

/** Severity filter, search and the page's own actions, in that order. */
export function PolicyToolbar({ severities, severity, onSeverity, search, onSearch, searchLabel, children }: {
  severities: string[];
  severity: string | null;
  onSeverity: (severity: string | null) => void;
  search: string;
  onSearch: (search: string) => void;
  searchLabel: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="ai-policy-toolbar">
      <div className="ai-policy-severity-pills">
        <span className="ai-policy-severity-pills-label">Severity</span>
        <div className="ai-policy-severity-pills-row">
          <button type="button" aria-pressed={severity === null} className={`ai-policy-severity-pill${severity === null ? ' is-active' : ''}`} onClick={() => onSeverity(null)}>
            All
          </button>
          {severities.map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={severity === option}
              className={`ai-policy-severity-pill${severity === option ? ' is-active' : ''}`}
              onClick={() => onSeverity(severity === option ? null : option)}
            >
              {formatLabel(option)}
            </button>
          ))}
        </div>
      </div>
      <div className="ai-policy-search">
        <input type="search" value={search} onChange={(event) => onSearch(event.target.value)} placeholder={searchLabel} aria-label={searchLabel} />
      </div>
      {children}
    </div>
  );
}

export function PolicySwitch({ label, checked, disabled, onChange }: {
  label: string;
  checked: boolean;
  disabled: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label className="ai-policy-toggle" onClick={(event) => event.stopPropagation()}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(event) => onChange(event.target.checked)} aria-label={label} />
      <span className="ai-policy-toggle-track" aria-hidden="true"><span className="ai-policy-toggle-thumb" /></span>
    </label>
  );
}
