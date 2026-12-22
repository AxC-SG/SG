import { PackageScopeRefreshPanel } from '../package-intelligence/PackageScopeRefreshPanel';
import { isVulnerableComponent } from './componentSecurity';
import React from 'react';
import { createPortal } from 'react-dom';
import { Pager } from '../../components/QueueControls';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api, type ApplicationCveItem, type ApplicationRiskSummary, type BomComponentSummaryItem } from '../../api/client';
import { cveWorkbenchApi } from '../cve-workbench/api';
import { timeAgo } from '../../lib/time';
import { pathForFindingDetail, pathForAiBomDeclaredResourceDetail } from '../../app/routes';
import { BomComponentDetailPanel } from './BomComponentDetailPanel';
import { CbomComponentDetailPanel } from '../cbom/CbomComponentDetailPanel';
import { ApplicationPqcTab } from '../cbom/ApplicationPqcTab';

async function allBomComponents() {
  const rows: BomComponentSummaryItem[] = [];
  for (let page = 0; ; page++) {
    const batch = await api.listBomComponents(page, 2000);
    rows.push(...batch);
    if (batch.length < 2000) return rows;
  }
}

type DependencyFilter = 'all' | 'vulnerable' | 'eol';
export function ColumnFilter({ label, options, selected, onChange }: {
  label: string; options: string[]; selected: string[]; onChange: (values: string[]) => void;
}) {
  const details = React.useRef<HTMLDetailsElement>(null);
  const menu = React.useRef<HTMLDivElement>(null);
  const [open, setOpen] = React.useState(false);
  const [position, setPosition] = React.useState({ top: 0, left: 0 });
  React.useEffect(() => {
    const outside = (event: PointerEvent) => {
      if (details.current && !details.current.contains(event.target as Node) && !menu.current?.contains(event.target as Node)) details.current.open = false;
    };
    const reposition = (event: Event) => {
      if (details.current && (!(event.target instanceof Node) || !menu.current?.contains(event.target))) details.current.open = false;
    };
    document.addEventListener('pointerdown', outside);
    window.addEventListener('scroll', reposition, true); window.addEventListener('resize', reposition);
    return () => { document.removeEventListener('pointerdown', outside); window.removeEventListener('scroll', reposition, true); window.removeEventListener('resize', reposition); };
  }, []);
  return <span className="application-column-heading">{label}
    <details ref={details} className="application-column-filter" onToggle={event => {
      const element = event.currentTarget;
      setOpen(element.open);
      const bounds = element.getBoundingClientRect();
      setPosition({ top: Math.max(8, Math.min(bounds.bottom + 6, window.innerHeight - 320)), left: Math.max(8, Math.min(bounds.left, window.innerWidth - 330)) });
    }} onKeyDown={event => {
      if (event.key === 'Escape' && details.current) { details.current.open = false; details.current.querySelector('summary')?.focus(); }
    }}>
      <summary aria-label={`Filter ${label}`} title={`Filter ${label}`} className={selected.length ? 'is-filtered' : undefined}>
        <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path fill="currentColor" d="M1 2h14L9.5 8.5V14l-3-1.5v-4z" /></svg>
        {selected.length > 0 && <span>{selected.length}</span>}
      </summary>
      {open && createPortal(<div ref={menu} className="application-column-filter-options" style={{ position: 'fixed', top: position.top, left: position.left, right: 'auto' }} role="group" aria-label={`${label} filter options`} onKeyDown={event => {
        if (event.key === 'Escape' && details.current) { details.current.open = false; details.current.querySelector('summary')?.focus(); }
      }}>
        {options.map(value => <label key={value}>
          <input type="checkbox" checked={selected.includes(value)} onChange={event => onChange(event.target.checked ? [...selected, value] : selected.filter(item => item !== value))} />
          {label === 'Risk' ? <RiskPill level={value} /> : value}
        </label>)}
        {selected.length > 0 && <button type="button" className="btn btn-secondary btn-sm" onClick={() => onChange([])}>Clear {label}</button>}
      </div>, document.body)}
    </details>
  </span>;
}


// ── Shared pills / helpers ────────────────────────────────────────────────────

function BomTypeBadge({ type }: { type: string }) {
  const label = type === 'AI_BOM' ? 'AI BOM' : type;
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
      {label}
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

function SeverityPill({ severity }: { severity: string | null }) {
  const map: Record<string, string> = {
    CRITICAL: 'status-pill status-failure',
    HIGH:     'status-pill status-warning',
    MEDIUM:   'status-pill status-unknown',
    LOW:      'status-pill status-open',
  };
  return <span className={map[severity ?? ''] ?? 'status-pill'}>{severity ?? '—'}</span>;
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

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div style={{ display: 'flex', gap: 12, padding: '8px 0', borderBottom: '1px solid var(--dp-border)' }}>
      <span style={{ width: 160, flexShrink: 0, fontSize: 11, fontWeight: 600, textTransform: 'uppercase', color: 'var(--dp-text-2)', paddingTop: 1 }}>
        {label}
      </span>
      <span style={{ fontSize: 13 }}>{children}</span>
    </div>
  );
}

function StatCard({ label, value, color, onClick }: { label: string; value: React.ReactNode; color?: string; onClick?: () => void }) {
  const content = <><div style={{ fontSize: 22, fontWeight: 700, color: color ?? 'var(--dp-text)' }}>{value}</div>
    <div className="panel-caption" style={{ fontSize: 10 }}>{label}</div></>;
  const style = { padding: '12px 16px', textAlign: 'center' as const, minWidth: 90 };
  return onClick ? <button type="button" className="panel application-stat-link" style={style} onClick={onClick} aria-label={`${label}: ${value}`} title={label === 'Vulnerable' ? 'Components with applicable vulnerabilities or open security findings across all BOM types' : undefined}>{content}</button>
    : <div className="panel" style={style}>{content}</div>;
}

// ── Tab bar ───────────────────────────────────────────────────────────────────

type Tab = 'overview' | 'depends-on' | 'vulnerabilities' | 'findings' | 'pqc';

function TabBar({ active, tabs, onSelect }: {
  active: Tab;
  tabs: { key: Tab; label: string }[];
  onSelect: (t: Tab) => void;
}) {
  return (
    <div style={{ display: 'flex', gap: 0, borderBottom: '2px solid var(--dp-border)', marginBottom: 20 }}>
      {tabs.map(({ key, label }) => (
        <button
          key={key}
          type="button"
          onClick={() => onSelect(key)}
          style={{
            padding: '8px 16px', border: 'none', background: 'none', cursor: 'pointer',
            fontSize: 13, fontWeight: active === key ? 700 : 500,
            color: active === key ? 'var(--dp-accent)' : 'var(--dp-text-2)',
            borderBottom: active === key ? '2px solid var(--dp-accent)' : '2px solid transparent',
            marginBottom: -2,
          }}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

// ── Overview tab ──────────────────────────────────────────────────────────────

function OverviewTab({ app, components, showDependencies }: { app: ApplicationRiskSummary; components: BomComponentSummaryItem[]; showDependencies: (filter?: DependencyFilter, bomType?: string) => void }) {
  const ai = useQuery({ queryKey: ['application-ai-context'], queryFn: () => api.listAiBomDeclaredResources(), enabled: app.bomTypes.includes('AI_BOM') });
  const componentIds = new Set(components.map(component => component.componentId));
  const resources = (ai.data ?? []).filter(resource => resource.bomComponentId && componentIds.has(resource.bomComponentId));
  return (
    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
      {/* Left — app details */}
      <div className="panel" style={{ padding: 16 }}>
        <h4 style={{ margin: '0 0 12px' }}>Application Details</h4>
        <DetailRow label="Name">{app.assetName}</DetailRow>
        <DetailRow label="Identifier">
          <span className="mono" style={{ fontSize: 11 }}>{app.assetIdentifier}</span>
        </DetailRow>
        <DetailRow label="Business criticality">
          <span className="status-pill status-auto_closed">{app.businessCriticality}</span>
        </DetailRow>
        <DetailRow label="BOM types">
          <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
            {app.bomTypes.length > 0
              ? app.bomTypes.map(t => <BomTypeBadge key={t} type={t} />)
              : '—'}
          </div>
        </DetailRow>
        <DetailRow label="Last ingested">
          {app.lastIngestedAt ? timeAgo(app.lastIngestedAt) : '—'}
        </DetailRow>
      </div>

      {/* Right — risk summary */}
      <div className="panel" style={{ padding: 16 }}>
        <h4 style={{ margin: '0 0 12px' }}>Risk Summary</h4>
        <DetailRow label="Risk level">{app.evaluationStatus && app.evaluationStatus !== 'EVALUATED' && app.riskScore === 0 ? 'Not fully evaluated' : <RiskPill level={app.riskLevel} />}</DetailRow>
        <DetailRow label="Evaluation">{app.evaluationStatus ?? 'Unknown'}</DetailRow>
        <DetailRow label="Cryptographic assets">{app.cryptoComponents ?? 0}</DetailRow>
        <DetailRow label="Crypto policy findings">{app.cryptoFindingCount ?? 0}</DetailRow>
        <DetailRow label="Declared AI resources"><button type="button" className="application-drilldown" onClick={() => showDependencies('all', 'AI_BOM')}>{app.declaredAiComponents ?? 0}</button></DetailRow>
        <DetailRow label="AI context"><div>
          <p style={{ margin: '0 0 6px' }}>{app.bomTypes.includes('AI_BOM') ? 'AI BOM declarations are present for this application.' : 'No AI BOM has been associated with this application.'}</p>
          <p className="panel-caption" style={{ margin: 0 }}>Declared models, datasets and integrations describe AI dependencies. Runtime deployment, policy violations and AI risk require observed evidence; missing evidence remains unknown.</p>
          {ai.isPending && app.bomTypes.includes('AI_BOM') && <p className="panel-caption">Loading AI context…</p>}
          {ai.isError && <p role="alert">AI resource details could not be loaded. <button type="button" className="application-drilldown" onClick={() => void ai.refetch()}>Retry AI context</button></p>}
          {resources.length > 0 && <ul style={{ paddingLeft: 18 }}>{resources.map(resource => <li key={resource.id}>
            <Link to={pathForAiBomDeclaredResourceDetail(resource.id)}>{resource.name}</Link>{resource.version ? ` · ${resource.version}` : ''}
            <span className="panel-caption"> · {resource.resourceKind} · deployment linkage: {resource.deploymentState}</span>
          </li>)}</ul>}
          {app.bomTypes.includes('AI_BOM') && <button type="button" className="application-drilldown" onClick={() => showDependencies('all', 'AI_BOM')}>View AI BOM dependencies</button>}
        </div></DetailRow>
        <DetailRow label="Risk score / 10">
          <div style={{ width: '100%' }}>
            {app.evaluationStatus && app.evaluationStatus !== 'EVALUATED' && app.riskScore === 0 ? 'Pending evaluation or missing evidence' : <RiskBarInline score={app.riskScore} level={app.riskLevel} />}
          </div>
        </DetailRow>
        <DetailRow label="Total components"><button type="button" className="application-drilldown" onClick={() => showDependencies()}>{app.totalComponents}</button></DetailRow>
        <DetailRow label="Vulnerable">
          <button type="button" className="application-drilldown" onClick={() => showDependencies('vulnerable')}>{app.vulnerableComponents}</button>
        </DetailRow>
        <DetailRow label="EOL components">
          <button type="button" className="application-drilldown" onClick={() => showDependencies('eol')}>{app.eolComponents}</button>
        </DetailRow>
        <DetailRow label="Critical CVEs">
          {app.criticalCveCount > 0
            ? <span style={{ fontWeight: 700, color: 'var(--dp-critical)' }}>{app.criticalCveCount}</span>
            : '0'}
        </DetailRow>
        <DetailRow label="High CVEs">
          {app.highCveCount > 0
            ? <span style={{ fontWeight: 700, color: 'var(--dp-high)' }}>{app.highCveCount}</span>
            : '0'}
        </DetailRow>
        <DetailRow label="Medium CVEs">{app.mediumCveCount}</DetailRow>
        <DetailRow label="Low CVEs">{app.lowCveCount}</DetailRow>
      </div>
    </div>
  );
}

// ── Depends On tab ────────────────────────────────────────────────────────────

function DependsOnTab({ app, initialFilter, initialBomType, onSelectComponent }: {
  app: ApplicationRiskSummary; initialFilter: DependencyFilter; initialBomType: string;
  onSelectComponent: (component: BomComponentSummaryItem) => void;
}) {
  const [query, setQuery] = React.useState('');
  const [quickFilter, setQuickFilter] = React.useState<DependencyFilter>(initialFilter);
  const [classifiers, setClassifiers] = React.useState<string[]>([]);
  const [licenses, setLicenses] = React.useState<string[]>([]);
  const [risks, setRisks] = React.useState<string[]>([]);
  const [eolStates, setEolStates] = React.useState<string[]>([]);
  const [bomType, setBomType] = React.useState(initialBomType);
  const { data, isPending, isError } = useQuery({ queryKey: ['bom-components'], queryFn: allBomComponents, staleTime: 60_000 });
  const appComponents = (data ?? []).filter(c => c.assetId === app.assetId);
  const classifier = (c: BomComponentSummaryItem) => c.ecosystem?.toUpperCase() || 'Unknown';
  const license = (c: BomComponentSummaryItem) => c.license?.trim() || 'Not declared';
  const eol = (c: BomComponentSummaryItem) => c.isEol ? 'EOL' : c.eolDate ? 'Not EOL' : 'Unknown';
  const options = (read: (c: BomComponentSummaryItem) => string) => [...new Set(appComponents.map(read))].sort();
  const filtered = appComponents.filter(c => {
    if (query && !c.packageName.toLowerCase().includes(query.toLowerCase())) return false;
    if (quickFilter === 'vulnerable' && !isVulnerableComponent(c)) return false;
    if (quickFilter === 'eol' && !c.isEol) return false;
    if (bomType && !c.bomTypes.includes(bomType)) return false;
    if (classifiers.length && !classifiers.includes(classifier(c))) return false;
    if (licenses.length && !licenses.includes(license(c))) return false;
    if (risks.length && !risks.includes(c.riskLevel || 'UNKNOWN')) return false;
    if (eolStates.length && !eolStates.includes(eol(c))) return false;
    return true;
  });
  const vulnerableCount = appComponents.filter(isVulnerableComponent).length;
  const eolCount = appComponents.filter(c => c.isEol).length;
  const reset = (quick: DependencyFilter = 'all') => {
    setQuery(''); setClassifiers([]); setLicenses([]); setRisks([]); setEolStates([]); setBomType(''); setQuickFilter(quick);
  };

  if (isPending) {
    return (
      <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
        <div className="loading-spinner" />
        <p className="panel-caption" style={{ marginTop: 12 }}>Loading components…</p>
      </div>
    );
  }
  if (isError) {
    return <div className="panel" style={{ padding: 32 }}><p style={{ color: 'var(--dp-critical)' }}>Failed to load components.</p></div>;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {/* Summary bar */}
      <div style={{ display: 'flex', gap: 12 }}>
        <StatCard label="Total" value={appComponents.length} onClick={() => reset()} />
        <StatCard label="Vulnerable" value={vulnerableCount} color={vulnerableCount > 0 ? 'var(--dp-high)' : undefined} onClick={() => reset(quickFilter === 'vulnerable' ? 'all' : 'vulnerable')} />
        <StatCard label="EOL" value={eolCount} color={eolCount > 0 ? '#d88f3d' : undefined} onClick={() => reset(quickFilter === 'eol' ? 'all' : 'eol')} />
      </div>

      {/* Filters */}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <input
          type="text"
          className="filter-input"
          placeholder="Filter component…"
          value={query}
          onChange={e => setQuery(e.target.value)}
          style={{ flex: '1 1 180px', minWidth: 140 }}
        />
        <label>BOM type <select aria-label="BOM type filter" className="filter-input" value={bomType} onChange={event => setBomType(event.target.value)}>
          <option value="">All BOM types</option><option value="SBOM">SBOM</option><option value="AI_BOM">AI BOM</option><option value="CBOM">CBOM</option><option value="VENDOR">Vendor BOM</option>
        </select></label>
        {quickFilter !== 'all' && <span className="panel-caption">{quickFilter === 'vulnerable' ? 'Vulnerable components only' : 'EOL components only'}</span>}
        {(query || bomType || quickFilter !== 'all' || classifiers.length || licenses.length || risks.length || eolStates.length) ? <button type="button" className="btn btn-secondary btn-sm" onClick={() => reset()}>Clear filters</button> : null}
      </div>

      <div className="panel-caption" style={{ fontSize: 11 }}>
        Showing {filtered.length} of {appComponents.length} components
      </div>

      {appComponents.length === 0 ? (
        <div className="empty-state"><p>No components found for this application.</p></div>
      ) : (
        <div className="panel">
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Component</th>
                  <th><ColumnFilter label="Classifier" options={options(classifier)} selected={classifiers} onChange={setClassifiers} /></th>
                  <th>Version</th>
                  <th><ColumnFilter label="License" options={options(license)} selected={licenses} onChange={setLicenses} /></th>
                  <th>PURL</th>
                      <th><ColumnFilter label="Risk" options={['CRITICAL','HIGH','MEDIUM','LOW','NONE','UNKNOWN']} selected={risks} onChange={setRisks} /></th>
                  <th><ColumnFilter label="EOL" options={['EOL','Not EOL','Unknown']} selected={eolStates} onChange={setEolStates} /></th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 && <tr><td colSpan={8}><p className="panel-caption">No components match the current filters.</p></td></tr>}
                {filtered.map(c => (
                  <tr key={c.componentId}>
                    <td style={{ fontWeight: 600 }}><button type="button" className="application-drilldown" onClick={() => onSelectComponent(c)}>{c.packageName}</button></td>
                    <td>
                      {c.ecosystem
                        ? <span className="status-pill status-auto_closed">{c.ecosystem}</span>
                        : <span className="panel-caption">—</span>}
                    </td>
                    <td className="mono">{c.version ?? '—'}</td>
                    <td>{c.license ?? '—'}</td>
                    <td>
                      {c.purl
                        ? <span className="mono panel-caption" style={{ fontSize: 10 }}>{c.purl}</span>
                        : '—'}
                    </td>
                    <td>
                      {c.totalCveCount > 0 ? (
                        <div style={{ display: 'flex', gap: 4 }}>
                          <span style={{ fontWeight: 600 }}>{c.totalCveCount}</span>
                          {c.criticalCveCount > 0 && <span style={{ color: 'var(--dp-critical)', fontSize: 11 }}>{c.criticalCveCount}C</span>}
                          {c.highCveCount > 0 && <span style={{ color: 'var(--dp-high)', fontSize: 11 }}>{c.highCveCount}H</span>}
                        </div>
                      ) : <span className="panel-caption">—</span>}
                    </td>
                    <td><RiskPill level={c.riskLevel} /></td>
                    <td>
                      {c.isEol
                        ? <span className="status-pill status-failure">EOL</span>
                        : <span className="panel-caption">—</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Vulnerabilities tab ───────────────────────────────────────────────────────

function VulnerabilitiesTab({ app }: { app: ApplicationRiskSummary }) {
  const { data: cves, isPending, isError } = useQuery<ApplicationCveItem[]>({
    queryKey: ['app-cves', app.assetId],
    queryFn: () => api.getApplicationCves(app.assetId),
  });

  const severityOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const sorted = [...(cves ?? [])].sort((a, b) =>
    (severityOrder[a.severity ?? ''] ?? 9) - (severityOrder[b.severity ?? ''] ?? 9)
  );

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const c of sorted) {
    const s = c.severity?.toUpperCase() ?? '';
    if (s in counts) counts[s as keyof typeof counts]++;
  }

  if (isPending) {
    return (
      <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
        <div className="loading-spinner" />
        <p className="panel-caption" style={{ marginTop: 12 }}>Loading vulnerabilities…</p>
      </div>
    );
  }
  if (isError) {
    return <div className="panel" style={{ padding: 32 }}><p style={{ color: 'var(--dp-critical)' }}>Failed to load vulnerabilities.</p></div>;
  }

  if (sorted.length === 0) {
    return (
      <div className="empty-state">
        <p>No CVEs correlated for <strong>{app.assetName}</strong>.</p>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', gap: 12 }}>
        <StatCard label="Critical" value={counts.CRITICAL} color={counts.CRITICAL > 0 ? 'var(--dp-critical)' : undefined} />
        <StatCard label="High"     value={counts.HIGH}     color={counts.HIGH > 0 ? 'var(--dp-high)' : undefined} />
        <StatCard label="Medium"   value={counts.MEDIUM}   color={counts.MEDIUM > 0 ? '#d88f3d' : undefined} />
        <StatCard label="Low"      value={counts.LOW} />
      </div>
      <div className="panel">
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>CVE</th>
                <th>Severity</th>
                <th>CVSS</th>
                <th>EPSS</th>
                <th>Matched Software</th>
                <th>Version</th>
                <th>Last Evaluated</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map(c => (
                <tr key={c.vulnerabilityId}>
                  <td>
                    <Link className="mono" style={{ fontWeight: 600 }} to={`/vuln-repo/org-cves/${encodeURIComponent(c.externalId)}`}>
                      {c.externalId}
                    </Link>
                  </td>
                  <td><SeverityPill severity={c.severity ?? 'UNKNOWN'} /></td>
                  <td>{c.cvssScore != null ? c.cvssScore.toFixed(1) : '—'}</td>
                  <td>{c.epssScore != null ? `${(c.epssScore * 100).toFixed(2)}%` : '—'}</td>
                  <td style={{ fontWeight: 500 }}>{c.packageName}</td>
                  <td className="mono">{c.version ?? '—'}</td>
                  <td className="panel-caption">{c.lastEvaluatedAt ? timeAgo(c.lastEvaluatedAt) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// ── Findings tab ──────────────────────────────────────────────────────────────

function FindingsTab({ app }: { app: ApplicationRiskSummary }) {
  const [page, setPage] = React.useState(0);
  const { data, isPending, isError, isFetching } = useQuery({
    queryKey: ['findings', 'app-findings', app.assetId, page],
    queryFn: () => api.getApplicationFindings(app.assetId, page, 50),
  });

  const findings = data?.items ?? [];
  const severityOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const sorted = [...findings].sort((a, b) =>
    (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9)
  );

  if (isPending) {
    return (
      <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
        <div className="loading-spinner" />
        <p className="panel-caption" style={{ marginTop: 12 }}>Loading findings…</p>
      </div>
    );
  }
  if (isError) {
    return <div className="panel" style={{ padding: 32 }}><p style={{ color: 'var(--dp-critical)' }}>Failed to load findings.</p></div>;
  }
  if (findings.length === 0) {
    return <div className="empty-state"><p>No findings for <strong>{app.assetName}</strong>.</p></div>;
  }

  return (
    <div className="panel">
      <div className="panel-caption" style={{ padding: '0 0 10px', fontSize: 11 }}>
        {data?.totalItems ?? findings.length} open software findings
        <Pager page={page} totalPages={data?.totalPages ?? 0} disabled={isFetching} onPrevious={() => setPage(current => Math.max(0, current - 1))} onNext={() => setPage(current => current + 1)} />
      </div>
      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Severity</th>
              <th>Component</th>
              <th>Affected versions</th>
              <th>Status</th>
              <th>EPSS</th>
              <th>First seen</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map(f => {
              const exposures = f.exposures?.filter(e => e.state !== 'CLEARED');
              const versions = [...new Set(exposures ? exposures.map(e => e.version).filter((v): v is string => !!v) : [f.packageVersion].filter(Boolean))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
              return <tr key={f.id}>
                <td className="mono" style={{ fontWeight: 600, whiteSpace: 'nowrap' }}><Link to={pathForFindingDetail(f.displayId || f.id)}>{f.displayId}</Link></td>
                <td>
                  <span className={`status-pill ${f.severity === 'CRITICAL' ? 'status-failure' : f.severity === 'HIGH' ? 'status-warning' : f.severity === 'MEDIUM' ? 'status-unknown' : 'status-open'}`}>
                    {f.severity}
                  </span>
                </td>
                <td style={{ fontWeight: 500 }}>{f.packageName}</td>
                <td className="mono" style={{ overflowWrap: 'anywhere' }}>{versions.join(', ') || '—'}</td>
                <td>
                  <span className={`status-pill ${f.status === 'OPEN' ? 'status-open' : f.status === 'RESOLVED' ? 'status-suppressed' : 'status-auto_closed'}`}>
                    {f.status.replace('_', ' ')}
                  </span>
                </td>
                <td>{f.epss != null ? `${(f.epss * 100).toFixed(2)}%` : '—'}</td>
                <td className="panel-caption" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>{timeAgo(f.firstObservedAt)}</td>
              </tr>;
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// ── Main panel ────────────────────────────────────────────────────────────────

export function ApplicationDetailPanel({
  app,
  onBack,
}: {
  app: ApplicationRiskSummary;
  onBack: () => void;
}) {
  const [activeTab, setActiveTab] = React.useState<Tab>('overview');
  const [selectedComponent, setSelectedComponent] = React.useState<BomComponentSummaryItem | null>(null);
  const [dependencySeed, setDependencySeed] = React.useState({ filter: 'all' as DependencyFilter, bomType: '', revision: 0 });
  const showDependencies = (filter: DependencyFilter = 'all', bomType = '') => {
    setDependencySeed(previous => ({ filter, bomType, revision: previous.revision + 1 })); setActiveTab('depends-on');
  };
  const [createMsg, setCreateMsg] = React.useState<string | null>(null);
  const queryClient = useQueryClient();

  // Pre-fetch component count from cached query
  const { data: components } = useQuery({
    queryKey: ['bom-components'],
    queryFn: allBomComponents,
    staleTime: 60_000,
  });
  const appComponents = (components ?? []).filter((c: BomComponentSummaryItem) => c.assetId === app.assetId);

  // Pre-fetch CVEs (also used by VulnerabilitiesTab via same queryKey)
  const { data: appCves } = useQuery<ApplicationCveItem[]>({
    queryKey: ['app-cves', app.assetId],
    queryFn: () => api.getApplicationCves(app.assetId),
    staleTime: 60_000,
  });

  const createFindingsMutation = useMutation({
    mutationFn: async () => {
      const cves = appCves ?? [];
      if (cves.length === 0) throw new Error('No CVEs to create findings for.');

      // Group component IDs by CVE externalId
      const cveComponentMap = new Map<string, string[]>();
      for (const c of cves) {
        const existing = cveComponentMap.get(c.externalId) ?? [];
        if (!existing.includes(c.componentId)) existing.push(c.componentId);
        cveComponentMap.set(c.externalId, existing);
      }

      const results = await Promise.all(
        Array.from(cveComponentMap.entries()).map(([externalId, componentIds]) => {
          const componentApplicabilityDecisions: Record<string, 'APPLICABLE'> =
            Object.fromEntries(componentIds.map(id => [id, 'APPLICABLE']));
          const componentAnalystDispositions: Record<string, 'IMPACTED'> =
            Object.fromEntries(componentIds.map(id => [id, 'IMPACTED']));
          return cveWorkbenchApi.createManualFindings(externalId, {
            justification: `Created from application: ${app.assetName}`,
            componentIds,
            componentApplicabilityDecisions,
            componentAnalystDispositions,
          });
        })
      );
      return results;
    },
    onSuccess: (results) => {
      const created = results.reduce((s, r) => s + r.createdCount + r.reopenedCount, 0);
      const alreadyOpen = results.reduce((s, r) => s + r.alreadyOpenCount, 0);
      setCreateMsg(
        created > 0
          ? `Created or reopened ${created} finding(s). ${alreadyOpen > 0 ? `${alreadyOpen} already open.` : ''}`
          : `${alreadyOpen} finding(s) already open — nothing new to create.`
      );
      void queryClient.invalidateQueries({ queryKey: ['findings', 'app-findings', app.assetId] });
    },
    onError: (err) => {
      setCreateMsg(err instanceof Error ? err.message : 'Failed to create findings.');
    },
  });

  const tabs: { key: Tab; label: string }[] = [
    { key: 'overview',        label: 'Overview' },
    { key: 'depends-on',      label: `Depends on (${appComponents.length || app.totalComponents})` },
    { key: 'vulnerabilities', label: `Vulnerabilities (${app.totalCveCount})` },
    { key: 'findings',        label: `Software findings (${app.findingCount})` },
    { key: 'pqc',             label: 'PQC readiness' },
  ];

  const componentDetail = selectedComponent ? (selectedComponent.ecosystem?.toLowerCase() === 'crypto'
    ? <CbomComponentDetailPanel componentId={selectedComponent.componentId} applicationName={app.assetName} backLabel="← Back to application dependencies" onClose={() => setSelectedComponent(null)} />
    : <BomComponentDetailPanel componentId={selectedComponent.componentId} seed={selectedComponent} backLabel="← Back to application dependencies" onClose={() => setSelectedComponent(null)} />) : null;
  return (<>{componentDetail}
    <div className="page-grid" style={{ gap: 0, display: selectedComponent ? 'none' : undefined }}>
      {/* Back nav */}
      <div style={{ marginBottom: 16 }}>
        <button type="button" className="btn btn-secondary btn-sm" onClick={onBack} style={{ fontSize: 12 }}>
          ← Back
        </button>
      </div>

      {/* Header */}
      <div className="panel" style={{ padding: '20px 24px', marginBottom: 20 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, flexWrap: 'wrap' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 4 }}>
              <h2 style={{ margin: 0, fontSize: 22 }}>{app.assetName}</h2>
              <span className={`status-pill ${
                app.riskLevel === 'CRITICAL' ? 'status-failure' :
                app.riskLevel === 'HIGH'     ? 'status-warning' :
                app.riskLevel === 'MEDIUM'   ? 'status-unknown' :
                app.riskLevel === 'LOW'      ? 'status-open'    : 'status-suppressed'
              }`}>{app.riskLevel}</span>
            </div>
            <div className="mono panel-caption" style={{ fontSize: 11, marginBottom: 8 }}>
              {app.assetIdentifier}
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              {app.bomTypes.map(t => <BomTypeBadge key={t} type={t} />)}
              <span className="status-pill status-auto_closed">{app.businessCriticality}</span>
              {app.lastIngestedAt && (
                <span className="panel-caption" style={{ fontSize: 11 }}>
                  Ingested {timeAgo(app.lastIngestedAt)}
                </span>
              )}
            </div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 12 }}>
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
              <StatCard label="Components"  value={app.totalComponents} onClick={() => showDependencies()} />
              <StatCard label="Vulnerable"  value={app.vulnerableComponents} onClick={() => showDependencies('vulnerable')} color={app.vulnerableComponents > 0 ? 'var(--dp-high)' : undefined} />
              <StatCard label="EOL"         value={app.eolComponents} onClick={() => showDependencies('eol')} color={app.eolComponents > 0 ? '#d88f3d' : undefined} />
              <StatCard label="CVEs"        value={app.totalCveCount} onClick={() => setActiveTab('vulnerabilities')} color={app.totalCveCount > 0 ? 'var(--dp-critical)' : undefined} />
              <StatCard label="Software findings" value={app.findingCount} onClick={() => setActiveTab('findings')} />
            </div>
            {app.totalCveCount > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 4 }}>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={createFindingsMutation.isPending || (appCves ?? []).length === 0}
                  onClick={() => { setCreateMsg(null); createFindingsMutation.mutate(); }}
                >
                  {createFindingsMutation.isPending ? 'Creating…' : 'Create Findings'}
                </button>
                {createMsg && (
                  <span style={{ fontSize: 11, color: createFindingsMutation.isError ? 'var(--dp-critical)' : 'var(--dp-success)', maxWidth: 280, textAlign: 'right' }}>
                    {createMsg}
                  </span>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      <TabBar active={activeTab} tabs={tabs} onSelect={setActiveTab} />

      {activeTab === 'overview' && <><OverviewTab app={app} components={appComponents} showDependencies={showDependencies} /><PackageScopeRefreshPanel kind="application" targetId={app.assetId} /></>}
      {activeTab === 'depends-on'      && <DependsOnTab key={dependencySeed.revision} app={app} initialFilter={dependencySeed.filter} initialBomType={dependencySeed.bomType} onSelectComponent={setSelectedComponent} />}
      {activeTab === 'vulnerabilities' && <VulnerabilitiesTab app={app} />}
      {activeTab === 'findings'        && <FindingsTab app={app} />}
      {activeTab === 'pqc'             && <ApplicationPqcTab assetId={app.assetId} />}
    </div></>
  );
}
