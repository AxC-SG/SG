import React from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api, type ApplicationRiskSummary, type FrameworkAlignment } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { timeAgo } from '../../lib/time';
import { ApplicationDetailPanel } from './ApplicationDetailPanel';
import { pathForInventoryView } from '../../app/routes';
import { FRAMEWORK_ALIGNMENTS, frameworkFilterKey, useFrameworkCoverage } from './frameworkAlignment';
import { LIBRARY_STATUSES, libraryStatusOf } from './cryptoReportModel';
import { HndlTag, PqcStatePill } from '../cbom/readiness/ReadinessParts';
import { PQC_STATE_LABELS, PQC_STATE_ORDER } from '../cbom/labels';

// ── Shared helpers ────────────────────────────────────────────────────────────

function bomLabel(type: string): string {
  return type === 'AI_BOM' ? 'AI BOM' : type;
}

function BomTypeBadge({ type }: { type: string }) {
  const colorMap: Record<string, { color: string; bg: string }> = {
    SBOM:   { color: '#2563eb', bg: 'color-mix(in srgb, #2563eb 12%, transparent)' },
    CBOM:   { color: '#7c3aed', bg: 'color-mix(in srgb, #7c3aed 12%, transparent)' },
    AI_BOM: { color: '#0891b2', bg: 'color-mix(in srgb, #0891b2 12%, transparent)' },
    VENDOR: { color: '#059669', bg: 'color-mix(in srgb, #059669 12%, transparent)' },
  };
  const { color, bg } = colorMap[type] ?? { color: 'var(--dp-text-2)', bg: 'var(--dp-surface-2)' };
  return (
    <span style={{
      display: 'inline-flex', alignItems: 'center', padding: '2px 8px',
      borderRadius: 999, fontSize: 11, fontWeight: 700, letterSpacing: '0.04em',
      color, background: bg, border: `1px solid ${color}40`,
    }}>
      {bomLabel(type)}
    </span>
  );
}

function RiskBadge({ level, score }: { level: string; score: number }) {
  const colorMap: Record<string, { color: string; bg: string }> = {
    CRITICAL: { color: 'var(--dp-critical)', bg: 'color-mix(in srgb, var(--dp-critical) 12%, transparent)' },
    HIGH:     { color: 'var(--dp-high)',     bg: 'color-mix(in srgb, var(--dp-high) 12%, transparent)' },
    MEDIUM:   { color: '#d88f3d',         bg: 'color-mix(in srgb, #d88f3d 12%, transparent)' },
    LOW:      { color: 'var(--dp-accent)',   bg: 'color-mix(in srgb, var(--dp-accent) 10%, transparent)' },
    NONE:     { color: 'var(--dp-text-2)',    bg: 'color-mix(in srgb, var(--dp-text-2) 8%, transparent)' },
  };
  const { color, bg } = colorMap[level] ?? colorMap['NONE'];
  return (
    <span style={{
      display: 'inline-flex', alignItems: 'center', gap: 6,
      padding: '3px 10px', borderRadius: 999, fontWeight: 700,
      fontSize: 13, color, background: bg, border: `1px solid ${color}60`,
    }}>
      <span style={{ fontSize: 16 }}>{score.toFixed(1)}</span>
      <span style={{ fontSize: 11, opacity: 0.85 }}>{level}</span>
    </span>
  );
}

function RiskPill({ level }: { level: string }) {
  const map: Record<string, string> = {
    CRITICAL: 'status-pill status-failure',
    HIGH:     'status-pill status-warning',
    MEDIUM:   'status-pill status-unknown',
    LOW:      'status-pill status-open',
    NONE:     'status-pill status-suppressed',
  };
  return <span className={map[level] ?? 'status-pill'}>{level}</span>;
}

function RiskBar({ score, level }: { score: number; level: string }) {
  const pct = (score / 10) * 100;
  const colorMap: Record<string, string> = {
    CRITICAL: 'var(--dp-critical)', HIGH: 'var(--dp-high)',
    MEDIUM: '#d88f3d', LOW: 'var(--dp-accent)', NONE: 'var(--dp-text-2)',
  };
  return (
    <div style={{ height: 5, borderRadius: 999, background: 'var(--dp-border)', overflow: 'hidden', margin: '6px 0 10px' }}>
      <div style={{ height: '100%', width: `${pct}%`, background: colorMap[level] ?? colorMap['NONE'], borderRadius: 999, transition: 'width 0.4s ease' }} />
    </div>
  );
}

function RiskBarInline({ score, level }: { score: number; level: string }) {
  const colorMap: Record<string, string> = {
    CRITICAL: 'var(--dp-critical)', HIGH: 'var(--dp-high)',
    MEDIUM: '#d88f3d', LOW: 'var(--dp-accent)', NONE: 'var(--dp-text-2)',
  };
  const color = colorMap[level] ?? colorMap['NONE'];
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <div style={{ flex: 1, height: 6, borderRadius: 999, background: 'var(--dp-border)', overflow: 'hidden', minWidth: 60 }}>
        <div style={{ height: '100%', borderRadius: 999, width: `${Math.min(100, score * 10)}%`, background: color }} />
      </div>
      <span style={{ fontSize: 11, fontWeight: 700, color, minWidth: 28 }}>{score.toFixed(1)}</span>
    </div>
  );
}

function CveSeverityRow({ critical, high, medium, low }: {
  critical: number; high: number; medium: number; low: number;
}) {
  const chips = [
    { count: critical, label: 'CRITICAL', color: 'var(--dp-critical)' },
    { count: high,     label: 'HIGH',     color: 'var(--dp-high)' },
    { count: medium,   label: 'MED',      color: '#d88f3d' },
    { count: low,      label: 'LOW',      color: 'var(--dp-accent)' },
  ].filter(c => c.count > 0);

  if (chips.length === 0) return <span className="panel-caption" style={{ fontSize: 11 }}>No CVEs correlated</span>;
  return (
    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
      {chips.map(({ count, label, color }) => (
        <span key={label} style={{
          display: 'inline-flex', alignItems: 'center', gap: 3,
          padding: '1px 7px', borderRadius: 999, fontSize: 11, fontWeight: 600,
          color, border: `1px solid ${color}50`,
          background: `color-mix(in srgb, ${color} 8%, transparent)`,
        }}>
          {count} {label}
        </span>
      ))}
    </div>
  );
}

function CveInlineBar({ critical, high, medium, low, total }: {
  critical: number; high: number; medium: number; low: number; total: number;
}) {
  if (total === 0) return <span className="panel-caption">—</span>;
  return (
    <div style={{ display: 'flex', gap: 4, alignItems: 'center', flexWrap: 'wrap' }}>
      {critical > 0 && <span style={{ fontWeight: 700, color: 'var(--dp-critical)', fontSize: 12 }}>{critical}C</span>}
      {high > 0     && <span style={{ fontWeight: 700, color: 'var(--dp-high)',     fontSize: 12 }}>{high}H</span>}
      {medium > 0   && <span style={{ fontWeight: 700, color: '#d88f3d',         fontSize: 12 }}>{medium}M</span>}
      {low > 0      && <span style={{ fontWeight: 700, color: 'var(--dp-text-2)',     fontSize: 12 }}>{low}L</span>}
    </div>
  );
}

// ── Summary widgets ───────────────────────────────────────────────────────────

const PQC_WIDGET_ROWS = [
  { state: 'PQC_READY', color: 'var(--dp-success, #2f7d4f)' },
  { state: 'IN_TRANSITION', color: 'var(--dp-accent, #5b5bd6)' },
  { state: 'QUANTUM_VULNERABLE', color: 'var(--dp-critical, #b42318)' },
  { state: 'CLASSICALLY_WEAK', color: 'var(--dp-warning)' },
  { state: 'INSUFFICIENT_EVIDENCE', color: 'var(--dp-warning)' },
  { state: 'NO_CRYPTO_EVIDENCE', color: null },
] as const;

function SummaryWidgets({ apps, onSelectReadiness }: { apps: ApplicationRiskSummary[]; onSelectReadiness: (state: string) => void }) {
  const highRisk = apps.filter(a => a.riskLevel === 'CRITICAL' || a.riskLevel === 'HIGH').length;
  const totalComponents = apps.reduce((s, a) => s + a.totalComponents, 0);
  const totalVulnerable = apps.reduce((s, a) => s + a.vulnerableComponents, 0);
  const totalCritical = apps.reduce((s, a) => s + a.criticalCveCount, 0);
  const bomTypeSet = new Set(apps.flatMap(a => a.bomTypes));
  const pqcCount = (state: string) => apps.filter(a => a.pqcState === state).length;
  const stats = [
    { label: 'Applications tracked',  value: apps.length,                      sub: `${highRisk} high / critical risk` },
    { label: 'Total components',      value: totalComponents.toLocaleString(),  sub: 'across all BOMs' },
    { label: 'Vulnerable components', value: totalVulnerable,                   sub: `${totalCritical} critical CVEs · includes open security findings` },
    { label: 'BOM types ingested',    value: bomTypeSet.size,                   sub: [...bomTypeSet].map(bomLabel).join(' · ') || '—' },
  ];
  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 12, marginBottom: 20 }}>
      {stats.map(({ label, value, sub }) => (
        <div key={label} className="panel" style={{ padding: '16px 20px' }}>
          <div className="panel-caption" style={{ marginBottom: 4 }}>{label}</div>
          <div style={{ fontSize: 28, fontWeight: 700, lineHeight: 1.15 }}>{value}</div>
          <div className="panel-caption" style={{ marginTop: 4 }}>{sub}</div>
        </div>
      ))}
      <div className="panel" style={{ padding: '16px 20px' }} aria-label="PQC readiness">
        <div className="panel-caption" style={{ marginBottom: 6 }}>PQC readiness</div>
        <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 4 }}>
          {PQC_WIDGET_ROWS.map(({ state, color }) => (
            <li key={state}>
              <button type="button" className="btn-link" aria-label={`Show ${pqcCount(state)} ${PQC_STATE_LABELS[state]} applications`} onClick={() => onSelectReadiness(state)} style={{ width: '100%', padding: '2px 0', color: 'inherit', textAlign: 'left', display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600, fontSize: 14 }}>
              <span aria-hidden="true" style={{ width: 9, height: 9, borderRadius: '50%', flex: 'none',
                ...(color ? { background: color } : { border: '2px solid var(--dp-text-muted, #6b7280)' }) }} />
              <span style={{ flex: 1 }}>{PQC_STATE_LABELS[state]}</span>
              <span>{pqcCount(state)}</span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

// ── Card view (top 10) ────────────────────────────────────────────────────────

function AppCard({ app, onSelect }: { app: ApplicationRiskSummary; onSelect: (app: ApplicationRiskSummary) => void }) {
  const borderColor =
    app.riskLevel === 'CRITICAL' ? 'color-mix(in srgb, var(--dp-critical) 35%, transparent)' :
    app.riskLevel === 'HIGH'     ? 'color-mix(in srgb, var(--dp-high) 30%, transparent)' :
    'var(--dp-border)';

  return (
    <div
      className="panel"
      onClick={() => onSelect(app)}
      style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 12, border: `1px solid ${borderColor}`, cursor: 'pointer' }}
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
        <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 8 }}>
          <span style={{ fontWeight: 700, fontSize: 16 }}>{app.assetName}</span>
          <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
            {app.bomTypes.map(t => <BomTypeBadge key={t} type={t} />)}
          </div>
        </div>
        <div className="panel-caption mono" style={{ fontSize: 11 }}>{app.assetIdentifier}</div>
      </div>

      <div>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 }}>
          {app.evaluationStatus && app.evaluationStatus !== 'EVALUATED' && app.riskScore === 0
            ? <span className="panel-caption">{app.evaluationStatus === 'IN_PROGRESS' ? 'Evaluation in progress' : 'Not fully evaluated'}</span>
            : <RiskBadge level={app.riskLevel} score={app.riskScore} />}
          <span className="panel-caption" style={{ fontSize: 11 }}>Scout Risk Score / 10</span>
        </div>
        <RiskBar score={app.riskScore} level={app.riskLevel} />
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
        {[
          { value: app.totalComponents,    label: 'components' },
          { value: app.vulnerableComponents, label: 'vulnerable' },
          { value: app.eolComponents,      label: 'EOL' },
        ].map(({ value, label }) => (
          <div key={label} style={{ textAlign: 'center', padding: '8px 4px', borderRadius: 6, background: 'var(--dp-surface-2)', border: '1px solid var(--dp-border)' }}>
            <div style={{ fontWeight: 700, fontSize: 18 }}>{value}</div>
            <div className="panel-caption" style={{ fontSize: 11 }}>{label}</div>
          </div>
        ))}
      </div>

      <CveSeverityRow critical={app.criticalCveCount} high={app.highCveCount} medium={app.mediumCveCount} low={app.lowCveCount} />
      {(app.declaredAiComponents ?? 0) > 0 && <p className="panel-caption">{app.declaredAiComponents} declared AI resources · runtime policy coverage requires observed evidence</p>}
      <div className="panel-caption" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>PQC readiness: <PqcStatePill state={app.pqcState} /></div>
      {(app.cryptoComponents ?? 0) > 0 && <p className="panel-caption">{app.cryptoComponents} cryptographic assets · {app.cryptoFindingCount ?? 0} open crypto policy findings</p>}
      <details onClick={event => event.stopPropagation()}>
        <summary>Risk calculation and coverage</summary>
        <p className="panel-caption">Software CVEs: severity-weighted mean (Critical 10, High 7, Medium 4, Low 1). Cryptography: highest finding severity adjusted for sensitivity, transmission and lifecycle, capped at 10. Application score takes the higher of these scores. AI declarations do not establish runtime violations.</p>
        <p className="panel-caption">Crypto risk: {(app.cryptoRiskScore ?? 0).toFixed(2)} / 10. Evaluation: {app.evaluationStatus ?? 'Unknown'}. Missing evidence and incomplete evaluation are not a clean security result. Business criticality is shown separately and does not change this score.</p>
      </details>

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 8, borderTop: '1px solid var(--dp-border)' }}>
        <span className="panel-caption" style={{ fontSize: 11 }}>
          {app.lastIngestedAt ? `Ingested ${timeAgo(app.lastIngestedAt)}` : 'Not yet ingested'}
        </span>
        <span className="panel-caption" style={{ fontSize: 11 }}>{app.businessCriticality}</span>
      </div>
    </div>
  );
}

/** Every framework's answer for one application in one cell, with the reasons together below. */
function FrameworkResults({ results }: { results: { id: string; name: string; result: FrameworkAlignment; reasons: string[] }[] }) {
  const explained = results.filter(entry => entry.reasons.length > 0);
  return <>
    {results.map(entry => <div key={entry.id}><strong>{entry.name}</strong>: {FRAMEWORK_ALIGNMENTS[entry.result].label}</div>)}
    {explained.length > 0 && <details>
      <summary className="panel-caption">Why</summary>
      {explained.map(entry => <div key={entry.id}>
        <strong>{entry.name}</strong>
        <ul>{entry.reasons.map(reason => <li key={reason}>{reason}</li>)}</ul>
      </div>)}
    </details>}
  </>;
}

// ── List view (all applications) ──────────────────────────────────────────────

function AllApplicationsListView({
  apps,
  readinessFilter,
  setReadinessFilter,
  libraryFilter,
  setLibraryFilter,
  frameworkFilter,
  setFrameworkFilter,
  backLabel,
  onBack,
  onClear,
  onSelect,
}: {
  apps: ApplicationRiskSummary[];
  readinessFilter: string;
  setReadinessFilter: (state: string) => void;
  libraryFilter: string;
  setLibraryFilter: (status: string) => void;
  frameworkFilter: string;
  setFrameworkFilter: (key: string) => void;
  backLabel: string;
  onBack: () => void;
  onClear: () => void;
  onSelect: (app: ApplicationRiskSummary) => void;
}) {
  const [riskFilter, setRiskFilter] = React.useState<string>('ALL');
  const [sortBy, setSortBy] = React.useState<'risk' | 'name' | 'components'>('risk');

  // Library coverage lives with the BOM reports, so the filter reads the same data the report counted.
  const libraryQuery = useQuery({ queryKey: ['crypto-inventory-reports', undefined], queryFn: () => api.getCryptoInventoryReports(), enabled: Boolean(libraryFilter), staleTime: 60_000 });
  const libraryStatuses = new Map(libraryQuery.data?.applications.map(app => [app.id, libraryStatusOf(app)]));
  const libraryPending = Boolean(libraryFilter) && !libraryQuery.data;

  // The Frameworks column and filter read the coverage the report counted. One column holds every framework, so adding one adds a line.
  const frameworkQuery = useFrameworkCoverage();
  const frameworks = frameworkQuery.data?.frameworks ?? [];
  const framework = frameworks.find(entry => frameworkFilter.startsWith(`${entry.id}:`));
  const frameworkResults = new Map(frameworks.map(entry => [entry.id, new Map(entry.applications.map(app => [app.id, app]))]));
  const resultsOf = (assetId: string) => frameworks.map(entry => {
    const answer = frameworkResults.get(entry.id)?.get(assetId);
    return { id: entry.id, name: entry.name, result: answer?.result ?? 'UNKNOWN' as FrameworkAlignment, reasons: answer?.reasons ?? [] };
  });
  const frameworkPending = Boolean(frameworkFilter) && !frameworkQuery.data;
  const pending = libraryPending || frameworkPending;

  const filtered = apps.filter(app => (riskFilter === 'ALL' || app.riskLevel === riskFilter)
    && (!libraryFilter || (libraryStatuses.get(app.assetId) ?? 'NOT_ASSESSED') === libraryFilter)
    && (!frameworkFilter || frameworkFilterKey(framework?.id ?? '', frameworkResults.get(framework?.id ?? '')?.get(app.assetId)?.result ?? 'UNKNOWN') === frameworkFilter)
    && (!readinessFilter || (readinessFilter === 'NOT_ASSESSED' ? !app.pqcState : app.pqcState === readinessFilter)));
  const sorted = [...filtered].sort((a, b) => {
    if (sortBy === 'risk') return b.riskScore - a.riskScore;
    if (sortBy === 'components') return b.totalComponents - a.totalComponents;
    return a.assetName.localeCompare(b.assetName);
  });

  return (
    <div className="page-grid ui2-inventory-family" style={{ gap: 16 }}>
      {/* Back nav */}
      <div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={onBack} style={{ fontSize: 12 }}>
          {backLabel}
        </button>
      </div>

      <div className="panel">
        {/* Header */}
        <div className="panel-header" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ margin: 0 }}>All Applications</h3>
            {!pending && <span className="panel-caption">{sorted.length} of {apps.length} applications</span>}
          </div>
          <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
            <select aria-label="Risk score filter" className="filter-input" style={{ width: 'auto' }} value={riskFilter} onChange={event => setRiskFilter(event.target.value)}>
              <option value="ALL">All risk levels</option>
              {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'].map(value => <option key={value} value={value}>{value.charAt(0) + value.slice(1).toLowerCase()}</option>)}
            </select>
            <select aria-label="PQC readiness filter" className="filter-input" style={{ width: 'auto' }} value={readinessFilter} onChange={event => setReadinessFilter(event.target.value)}>
              <option value="">All PQC readiness states</option>
              {PQC_STATE_ORDER.map(value => <option key={value} value={value}>{PQC_STATE_LABELS[value]}</option>)}
              <option value="NOT_ASSESSED">Not yet assessed</option>
            </select>
            <select aria-label="Library coverage filter" className="filter-input" style={{ width: 'auto' }} value={libraryFilter} onChange={event => setLibraryFilter(event.target.value)}>
              <option value="">All library coverage</option>
              {Object.entries(LIBRARY_STATUSES).map(([value, status]) => <option key={value} value={value}>{status.label}</option>)}
            </select>
            {(frameworks.length > 0 || frameworkFilter) && <select aria-label="Framework filter" className="filter-input" style={{ width: 'auto' }} value={frameworkFilter} onChange={event => setFrameworkFilter(event.target.value)}>
              <option value="">All framework results</option>
              {frameworks.map(entry => <optgroup key={entry.id} label={entry.name}>
                {(Object.keys(FRAMEWORK_ALIGNMENTS) as FrameworkAlignment[]).map(result =>
                  <option key={result} value={frameworkFilterKey(entry.id, result)}>{entry.name}: {FRAMEWORK_ALIGNMENTS[result].label}</option>)}
              </optgroup>)}
            </select>}
            {(riskFilter !== 'ALL' || readinessFilter || libraryFilter || frameworkFilter) && <button type="button" className="btn btn-secondary btn-sm" onClick={() => { setRiskFilter('ALL'); onClear(); }}>Clear filters</button>}
            <select className="filter-input" style={{ width: 'auto' }} value={sortBy} onChange={e => setSortBy(e.target.value as typeof sortBy)}>
              <option value="risk">Sort: Risk score</option>
              <option value="components">Sort: Components</option>
              <option value="name">Sort: Name</option>
            </select>
          </div>
        </div>

        {libraryPending ? (
          libraryQuery.isError
            ? <AsyncSection state="error" errorMessage="Library coverage could not be loaded." onRetry={() => void libraryQuery.refetch()}
                retryLabel="Retry library coverage" retrying={libraryQuery.isFetching} />
            : <p role="status" className="panel-caption">Loading library coverage…</p>
        ) : frameworkPending ? (
          frameworkQuery.isError
            ? <AsyncSection state="error" errorMessage="Framework coverage could not be loaded." onRetry={() => void frameworkQuery.refetch()}
                retryLabel="Retry framework coverage" retrying={frameworkQuery.isFetching} />
            : <p role="status" className="panel-caption">Loading framework coverage…</p>
        ) : sorted.length === 0 ? (
          <div className="empty-state"><p>No applications match the selected filter.</p></div>
        ) : (
          <div className="table-scroll">
            <table className="data-table applications-list-table">
              <thead>
                <tr>
                  <th>Application</th>
                  <th>BOM types</th>
                  <th>Components</th>
                  <th>Vulnerable</th>
                  <th>Software findings</th>
                  <th>Crypto findings</th>
                  <th>Frameworks</th>
                  <th className="application-readiness-cell">PQC readiness</th>
                  <th className="application-confidence-cell">Confidence</th>
                  <th>EOL</th>
                  <th>CVEs</th>
                  <th>Risk score</th>
                  <th>Ingested</th>
                </tr>
              </thead>
              <tbody>
                {sorted.map(app => (
                  <tr key={app.assetId}>
                    <td>
                      <button type="button" className="btn-link" style={{ fontWeight: 600 }} onClick={() => onSelect(app)}>
                        {app.assetName}
                      </button>
                      <div className="mono panel-caption" style={{ fontSize: 10 }}>{app.assetIdentifier}</div>
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        {app.bomTypes.length > 0
                          ? app.bomTypes.map(t => <BomTypeBadge key={t} type={t} />)
                          : <span className="panel-caption">—</span>}
                      </div>
                    </td>
                    <td style={{ fontWeight: 600 }}>{app.totalComponents}</td>
                    <td>
                      {app.vulnerableComponents > 0
                        ? <span style={{ fontWeight: 700, color: 'var(--dp-high)' }}>{app.vulnerableComponents}</span>
                        : <span className="panel-caption">0</span>}
                    </td>
                    <td>
                      {app.findingCount > 0
                        ? <span style={{ fontWeight: 700, color: 'var(--dp-accent)' }}>{app.findingCount}</span>
                        : <span className="panel-caption">—</span>}
                    </td>
                    <td>{app.cryptoFindingCount ?? 0}</td>
                    <td className="application-framework-cell">
                      {frameworkQuery.data ? <FrameworkResults results={resultsOf(app.assetId)} />
                        : <span className="panel-caption">{frameworkQuery.isError ? 'Not available' : 'Loading…'}</span>}
                    </td>
                    <td className="application-readiness-cell"><PqcStatePill state={app.pqcState} /> <HndlTag exposed={app.hndlExposed} /></td>
                    <td className="application-confidence-cell">{app.pqcConfidence == null ? <span className="panel-caption">—</span> : `${app.pqcConfidence}%`}</td>
                    <td>
                      {app.eolComponents > 0
                        ? <span style={{ fontWeight: 700, color: '#d88f3d' }}>{app.eolComponents}</span>
                        : <span className="panel-caption">0</span>}
                    </td>
                    <td>
                      <CveInlineBar
                        critical={app.criticalCveCount} high={app.highCveCount}
                        medium={app.mediumCveCount} low={app.lowCveCount} total={app.totalCveCount}
                      />
                    </td>
                    <td style={{ minWidth: 140 }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                        {app.evaluationStatus && app.evaluationStatus !== 'EVALUATED' && app.riskScore === 0 ? <span>Pending / incomplete</span> : <RiskPill level={app.riskLevel} />}
                        {app.evaluationStatus && app.evaluationStatus !== 'EVALUATED' && app.riskScore === 0
                          ? <span className="panel-caption">Not fully evaluated</span>
                          : <RiskBarInline score={app.riskScore} level={app.riskLevel} />}
                      </div>
                    </td>
                    <td className="panel-caption" style={{ whiteSpace: 'nowrap', fontSize: 11 }}>
                      {app.lastIngestedAt ? timeAgo(app.lastIngestedAt) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

type NavMode = 'cards' | 'list' | 'detail';

export function ApplicationsDashboard() {
  // The list filters are kept in the URL, so a BOM report row can link to exactly the applications it counts.
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const [fromReports] = React.useState(Boolean((useLocation().state as { fromReports?: boolean } | null)?.fromReports));
  const readinessFilter = params.get('readiness') ?? '';
  const libraryFilter = params.get('library') ?? '';
  const frameworkFilter = params.get('framework') ?? '';
  const setFilters = (next: { readiness?: string; library?: string; framework?: string }) => setParams(current => {
    const updated = new URLSearchParams(current);
    for (const [key, value] of Object.entries(next)) if (value) updated.set(key, value); else updated.delete(key);
    return updated;
  }, { replace: true });
  const setReadinessFilter = (readiness: string) => setFilters({ readiness });
  const [mode, setMode] = React.useState<NavMode>(readinessFilter || libraryFilter || frameworkFilter ? 'list' : 'cards');
  const [prevMode, setPrevMode] = React.useState<NavMode>('cards');
  const [selectedApp, setSelectedApp] = React.useState<ApplicationRiskSummary | null>(null);

  const selectApp = (app: ApplicationRiskSummary, from: NavMode) => {
    setPrevMode(from);
    setSelectedApp(app);
    setMode('detail');
  };

  const appRiskQuery = useQuery({
    queryKey: ['application-risk'],
    queryFn: () => api.getApplicationRisk(),
    refetchInterval: query => query.state.data?.some(app => app.evaluationStatus === 'IN_PROGRESS') ? 5000 : false,
  });
  const { data, isPending, isError } = appRiskQuery;

  const apps = data ?? [];

  if (isPending) {
    return (
      <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
        <div className="loading-spinner" />
        <p className="panel-caption" style={{ marginTop: 12 }}>Loading application risk data…</p>
      </div>
    );
  }
  if (isError) {
    return (
      <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
        <AsyncSection
          state="error"
          errorMessage="Failed to load application risk data."
          onRetry={() => void appRiskQuery.refetch()}
          retryLabel="Retry application risk"
          retrying={appRiskQuery.isFetching}
        />
      </div>
    );
  }
  if (apps.length === 0) {
    return (
      <div className="panel">
        <div className="empty-state">
          <p>No application assets found. Upload a BOM for an APPLICATION asset to see risk here.</p>
        </div>
      </div>
    );
  }

  if (mode === 'detail' && selectedApp) {
    return (
      <ApplicationDetailPanel
        app={apps.find(app => app.assetId === selectedApp.assetId) ?? selectedApp}
        onBack={() => { setMode(prevMode); setSelectedApp(null); }}
      />
    );
  }

  if (mode === 'list') {
    return (
      <AllApplicationsListView
        apps={apps}
        readinessFilter={readinessFilter}
        setReadinessFilter={setReadinessFilter}
        libraryFilter={libraryFilter}
        setLibraryFilter={library => setFilters({ library })}
        frameworkFilter={frameworkFilter}
        setFrameworkFilter={next => setFilters({ framework: next })}
        onClear={() => setFilters({ readiness: '', library: '', framework: '' })}
        backLabel={fromReports ? '← Back to BOM reports' : '← Back'}
        onBack={() => { if (fromReports) { navigate(pathForInventoryView('bom-components')); return; } setFilters({ readiness: '', library: '', framework: '' }); setMode('cards'); }}
        onSelect={app => selectApp(app, 'list')}
      />
    );
  }

  // Card view — top 10 by risk score
  const top10 = [...apps].sort((a, b) => b.riskScore - a.riskScore).slice(0, 10);

  return (
    <div className="page-grid ui2-inventory-family" style={{ gap: 0 }}>
      <SummaryWidgets apps={apps} onSelectReadiness={state => { setReadinessFilter(state); setMode('list'); }} />

      <div className="panel">
        <div className="panel-header" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3>Applications Risk Overview</h3>
            <span className="panel-caption">
              Top {top10.length} applications by risk score · applicable vulnerabilities and open security findings across all BOM types
            </span>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => { setFilters({ readiness: '', library: '', framework: '' }); setMode('list'); }}
          >
            View all ({apps.length})
          </button>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(320px, 1fr))', gap: 16, padding: '4px 0 8px' }}>
          {top10.map(app => <AppCard key={app.assetId} app={app} onSelect={a => selectApp(a, 'cards')} />)}
        </div>
      </div>
    </div>
  );
}
