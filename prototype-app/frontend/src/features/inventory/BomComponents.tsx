import { BreakdownBars } from './BreakdownBars';
import { CryptoInventoryReports } from './CryptoInventoryReports';
import { INITIAL_REPORTS_VIEW } from './cryptoReportModel';
import { isVulnerableComponent } from './componentSecurity';
import React from 'react';
import { useSearchParams } from 'react-router-dom';
import { componentIdentity } from './componentIdentity';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type ApplicationRiskSummary, type BomComponentSummaryItem } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { FindingSeverityChips } from '../findings/components/FindingSeverityChips';
import { BomComponentDetailPanel } from './BomComponentDetailPanel';
import { CbomComponentDetailPanel } from '../cbom/CbomComponentDetailPanel';
import { ApplicationDetailPanel, ColumnFilter } from './ApplicationDetailPanel';

const PAGE_SIZE = 100;
// Rows the server adds for a CBOM's cryptographic assets. Their componentId is the CBOM component id,
// so they open the CBOM component page instead of the software component detail.
const CRYPTO_ECOSYSTEM = 'crypto';

function isCrypto(item: BomComponentSummaryItem): boolean {
  return item.ecosystem === CRYPTO_ECOSYSTEM;
}

/** One name for a missing ecosystem, so its report row and the list filter select the same components. */
function ecosystemOf(item: BomComponentSummaryItem): string {
  return (item.ecosystem || 'other').toLowerCase();
}

function bomLabel(type: string): string {
  return type === 'AI_BOM' ? 'AI BOM' : type;
}

function BomTypeTag({ type }: { type: string }) {
  const colors: Record<string, string> = {
    SBOM: '#2563eb', AI_BOM: '#0891b2', CBOM: '#7c3aed', VENDOR: '#059669', UNMAPPED: '#d88f3d',
  };
  const color = colors[type] ?? 'var(--dp-text-2)';
  return (
    <span style={{
      display: 'inline-flex', padding: '2px 7px', borderRadius: 999,
      fontSize: 10, fontWeight: 700, letterSpacing: '0.05em',
      color, background: `color-mix(in srgb, ${color} 12%, transparent)`,
      border: `1px solid ${color}40`,
    }}>
      {type === 'UNMAPPED' ? 'Unmapped' : bomLabel(type)}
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

function CorrelationPill({ state }: { state: BomComponentSummaryItem['correlationState'] }) {
  const map: Record<string, string> = {
    APPLICABLE:     'status-pill inv-status-applicable',
    NOT_APPLICABLE: 'status-pill status-suppressed',
    UNKNOWN:        'status-pill status-unknown',
    UNCHECKED:      'status-pill status-auto_closed',
    NO_MATCH: 'status-pill status-suppressed',
    NOT_EVALUATED: 'status-pill status-auto_closed',
  };
  const label: Record<string, string> = {
    APPLICABLE:     'APPLICABLE',
    NOT_APPLICABLE: 'No match',
    UNKNOWN:        'UNKNOWN',
    UNCHECKED:      'Not evaluated',
    NOT_EVALUATED: 'Not evaluated',
    NO_MATCH: 'No match',
  };
  const descriptions: Record<string, string> = {
    NOT_APPLICABLE: 'Matched advisories were evaluated as not applicable. See evaluation details.',
    NO_MATCH: 'No advisory match in the intelligence used by the completed evaluation.',
    NOT_EVALUATED: 'No completed evaluation for the current component inputs.',
    UNCHECKED: 'No completed evaluation for the current component inputs.',
    UNKNOWN: 'Available evidence does not establish vulnerability applicability.',
  };
  return <span className={map[state] ?? 'status-pill'} title={descriptions[state]}>{label[state] ?? state}</span>;
}

/**
 * What BOM evidence says about the component's presence, which is distinct from its
 * ACTIVE/RETIRED status. CONFLICTING is the one that needs a person: one source asserted the
 * component is gone while another still reports it, and the system deliberately refuses to
 * pick a winner. WITHDRAWN means no source vouches for it any more -- presence unknown, not
 * disproved. LEGACY_UNKNOWN covers components predating contribution tracking.
 */
function EvidencePill({ state }: { state: BomComponentSummaryItem['bomEvidenceState'] }) {
  if (!state) return <span style={{ color: 'var(--dp-text-2)' }}>—</span>;
  const map: Record<string, string> = {
    SUPPORTED:      'status-pill inv-status-applicable',
    CONFLICTING:    'status-pill status-unknown',
    WITHDRAWN:      'status-pill status-suppressed',
    LEGACY_UNKNOWN: 'status-pill status-auto_closed',
  };
  const label: Record<string, string> = {
    SUPPORTED:      'SUPPORTED',
    CONFLICTING:    'CONFLICTING',
    WITHDRAWN:      'WITHDRAWN',
    LEGACY_UNKNOWN: 'UNKNOWN',
  };
  const title: Record<string, string> = {
    SUPPORTED:      'At least one BOM source currently reports this component.',
    CONFLICTING:    'One source asserted this component is absent while another still reports it. Needs review.',
    WITHDRAWN:      'No source vouches for this component any more. Its presence is unknown, not disproved.',
    LEGACY_UNKNOWN: 'Ingested before per-source evidence was tracked, so presence cannot be attributed.',
  };
  return <span className={map[state] ?? 'status-pill'} title={title[state] ?? ''}>{label[state] ?? state}</span>;
}

function correlationLabel(state: string): string {
  return ({ APPLICABLE: 'Applicable', NO_MATCH: 'No match', NOT_APPLICABLE: 'No match', UNCHECKED: 'Not evaluated', NOT_EVALUATED: 'Not evaluated', UNKNOWN: 'Unknown', DOCUMENT_LINK: 'Document link' } as Record<string,string>)[state] ?? state;
}
function evidenceLabel(state: BomComponentSummaryItem['bomEvidenceState']): string {
  return ({ SUPPORTED: 'Supported', CONFLICTING: 'Conflicting', WITHDRAWN: 'Withdrawn' } as Record<string,string>)[state ?? ''] ?? 'Unknown';
}
function eolLabel(component: BomComponentSummaryItem): string {
  return component.isEol ? 'EOL' : component.eolDate ? 'Not EOL' : 'Unknown';
}

type WidgetFilter = 'all' | 'unmapped' | 'vulnerable' | 'eol' | 'expired-certificates';

function WidgetRow({
  items,
  activeFilter,
  onFilter,
}: {
  items: BomComponentSummaryItem[];
  activeFilter: WidgetFilter;
  onFilter: (f: WidgetFilter) => void;
}) {
  const vulnerable = items.filter(isVulnerableComponent).length;
  const eol = items.filter((c) => c.isEol).length;
  const bomMapped = items.filter((c) => c.bomTypes.length > 0).length;
  const unmapped = items.length - bomMapped;
  const apps = new Set(items.map((c) => c.assetName)).size;

  const stats: { key: WidgetFilter; label: string; value: React.ReactNode; sub: string; color: string; clickable: boolean }[] = [
    { key: 'all',        label: 'Inventory Components', value: items.length.toLocaleString(), sub: `across ${apps} applications`,                                       color: 'var(--dp-text)', clickable: true },
    { key: 'unmapped',   label: 'Unmapped Inventory',    value: unmapped.toLocaleString(),     sub: 'active rows without BOM type',                                      color: '#d88f3d', clickable: true },
    { key: 'vulnerable', label: 'Vulnerable',            value: vulnerable,                    sub: `${items.filter(c => c.criticalCveCount > 0).length} with critical CVEs`, color: 'var(--dp-critical)', clickable: true },
    { key: 'eol',        label: 'EOL Components',        value: eol,                           sub: 'past end-of-life',                                                  color: '#d88f3d', clickable: true },
    { key: 'expired-certificates', label: 'Expired Certificates', value: items.filter(c => c.expiredCertificate === true).length, sub: 'past declared expiry date', color: 'var(--dp-critical)', clickable: true },
  ];

  return (
    <div className="inventory-component-stats" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 12 }}>
      {stats.map(({ key, label, value, sub, color, clickable }, idx) => {
        const isActive = activeFilter === key && key !== 'all';
        return (
          <div
            key={`${label}-${idx}`}
            className="panel"
            onClick={clickable ? () => onFilter(activeFilter === key && key !== 'all' ? 'all' : key) : undefined}
            style={{
              padding: '10px 12px', cursor: clickable ? 'pointer' : 'default',
              outline: isActive ? `2px solid ${color}` : 'none',
              outlineOffset: -2,
            }}
          >
            <div className="panel-caption" style={{ marginBottom: 4, fontSize: 11 }}>{label}</div>
            <div style={{ fontSize: 22, fontWeight: 700, color }}>{value}</div>
            <div className="panel-caption" style={{ marginTop: 3, fontSize: 11 }}>{sub}</div>
          </div>
        );
      })}
    </div>
  );
}

function LicenseBreakdown({ items, activeLicense, onLicenseFilter }: {
  items: BomComponentSummaryItem[];
  activeLicense: string | null;
  onLicenseFilter: (license: string) => void;
}) {
  const counts = new Map<string, number>();
  for (const component of items) {
    const license = component.license?.trim() ?? '';
    counts.set(license, (counts.get(license) ?? 0) + 1);
  }
  const rows = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([license, count]) => ({ key: license, label: license || 'Not declared', count }));
  return <section className="panel" aria-label="License distribution">
    <div className="panel-header"><div>
      <h4>Licenses</h4>
      <span className="panel-caption">Components by declared license</span>
    </div></div>
    <BreakdownBars rows={rows} total={items.length} unit="component" activeKey={activeLicense}
      emptyText="No component license data available."
      onSelect={onLicenseFilter} />
  </section>;
}

function EcosystemBreakdown({
  items,
  activeEcosystem,
  onEcosystemFilter,
}: {
  items: BomComponentSummaryItem[];
  activeEcosystem: string;
  onEcosystemFilter: (eco: string) => void;
}) {
  const counts: Record<string, number> = {};
  for (const c of items) {
    const eco = ecosystemOf(c);
    counts[eco] = (counts[eco] ?? 0) + 1;
  }
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([name, count]) => ({ key: name, label: name, count }));
  return <section className="panel" aria-label="Ecosystem breakdown">
    <div className="panel-header"><div>
      <h4>Ecosystem Breakdown</h4>
      <span className="panel-caption">Components by package ecosystem</span>
    </div></div>
    <BreakdownBars rows={rows} total={items.length} unit="component" activeKey={activeEcosystem || null}
      onSelect={onEcosystemFilter} />
  </section>;
}

function BomTypeBreakdown({
  items,
  activeBomType,
  onBomTypeFilter,
}: {
  items: BomComponentSummaryItem[];
  activeBomType: string;
  onBomTypeFilter: (t: string) => void;
}) {
  const bomTypeDefs = [
    { key: 'SBOM',   label: 'SBOM' },
    { key: 'AI_BOM', label: 'AI BOM' },
    { key: 'CBOM',   label: 'CBOM' },
    { key: 'VENDOR', label: 'Vendor' },
  ];
  const counts: Record<string, number> = {};
  for (const c of items) {
    for (const t of c.bomTypes) {
      counts[t] = (counts[t] ?? 0) + 1;
    }
  }
  const mappedCount = items.filter(c => c.bomTypes.length > 0).length;
  const unmappedCount = items.length - mappedCount;
  const rows = bomTypeDefs.filter(type => counts[type.key]).map(type => ({ ...type, count: counts[type.key] }))
    .sort((a, b) => b.count - a.count);
  return <section className="panel" aria-label="BOM type distribution">
    <div className="panel-header"><div>
      <h4>BOM Type Distribution</h4>
      <span className="panel-caption">
        {mappedCount.toLocaleString()} mapped · {unmappedCount.toLocaleString()} unmapped inventory rows
        <br />Components shared by multiple BOM types are counted in each type.
      </span>
    </div></div>
    <BreakdownBars rows={rows} total={items.length} unit="component" activeKey={activeBomType || null}
      onSelect={onBomTypeFilter} />
  </section>;
}

type BomTab = 'reports' | 'components';
const BOM_TABS: { key: BomTab; label: string }[] = [
  { key: 'reports', label: 'Reports' },
  { key: 'components', label: 'Components' },
];

type BomView = 'list' | 'component-detail' | 'app-detail' | 'cbom-detail';

type BomComponentsProps = {
  applicationId?: string;
  initialFilter?: 'all' | 'vulnerable' | 'eol' | 'expired-certificates';
  initialBomType?: string;
  onSelectComponent?: (component: BomComponentSummaryItem, initialVersion?: string) => void;
};

export function BomComponents({ applicationId, initialFilter = 'all', initialBomType = '', onSelectComponent }: BomComponentsProps = {}) {
  const [view, setView] = React.useState<BomView>('list');
  // The page keeps its tab in the URL, so a refresh or a link back from a component returns to it. Inside an
  // application the URL belongs to that page, and its counts link to the list, so the list opens first.
  const [searchParams, setSearchParams] = useSearchParams();
  const [scopedTab, setScopedTab] = React.useState<BomTab>('components');
  const tab: BomTab = applicationId ? scopedTab : searchParams.get('tab') === 'components' ? 'components' : 'reports';
  const selectTab = (next: BomTab) => {
    if (applicationId) { setScopedTab(next); return; }
    setSearchParams(current => {
      const params = new URLSearchParams(current);
      if (next === 'components') params.set('tab', next); else params.delete('tab');
      return params;
    }, { replace: true });
  };
  const [reportsView, setReportsView] = React.useState(INITIAL_REPORTS_VIEW);
  const [selectedComponent, setSelectedComponent] = React.useState<BomComponentSummaryItem | null>(null);
  const [initialComponentVersion, setInitialComponentVersion] = React.useState<string | undefined>();
  const [componentFromDependencies, setComponentFromDependencies] = React.useState(false);
  const openComponent = (component: BomComponentSummaryItem, fromDependencies = false, filterVersion = false) => {
    if (onSelectComponent) {
      onSelectComponent(component, filterVersion || fromDependencies ? component.version ?? undefined : undefined);
      return;
    }
    setComponentFromDependencies(fromDependencies);
    setInitialComponentVersion(filterVersion || fromDependencies ? component.version ?? undefined : undefined);
    setSelectedComponent(component);
    setView(isCrypto(component) ? 'cbom-detail' : 'component-detail');
  };
  const [selectedApp, setSelectedApp] = React.useState<ApplicationRiskSummary | null>(null);
  const [applicationReturnView, setApplicationReturnView] = React.useState<BomView>('component-detail');
  const queryClient = useQueryClient();
  const tabsId = React.useId();
  const openApplication = useMutation({
    mutationFn: async (assetId: string) => {
      const applications = await queryClient.fetchQuery({ queryKey: ['application-risk'], queryFn: () => api.getApplicationRisk(), staleTime: 60_000 });
      const application = applications.find(app => app.assetId === assetId);
      if (!application) throw new Error('Application details are unavailable. Refresh the list and try again.');
      return application;
    },
    onSuccess: application => {
      setSelectedApp(application);
      setApplicationReturnView('list');
      setView('app-detail');
    },
  });
  const [query, setQuery] = React.useState('');
  const [ecosystemFilter, setEcosystemFilter] = React.useState('');
  const [riskFilter, setRiskFilter] = React.useState('');
  const [bomTypeFilter, setBomTypeFilter] = React.useState(initialBomType);
  const [licenseFilter, setLicenseFilter] = React.useState<string | null>(null);
  const [correlations, setCorrelations] = React.useState<string[]>([]);
  const [evidenceStates, setEvidenceStates] = React.useState<string[]>([]);
  const [eolStates, setEolStates] = React.useState<string[]>([]);
  const [widgetFilter, setWidgetFilter] = React.useState<WidgetFilter>(initialFilter);
  const [page, setPage] = React.useState(0);
  const [countSelection, setCountSelection] = React.useState<{ kind: 'applications' | 'dependencies'; name: string; members: BomComponentSummaryItem[] } | null>(null);
  const [countQuery, setCountQuery] = React.useState('');
  const countListRef = React.useRef<HTMLDivElement>(null);
  const showCountList = (kind: 'applications' | 'dependencies', members: BomComponentSummaryItem[]) => {
    setCountSelection({ kind, name: members[0].packageName, members });
    setCountQuery('');
    openApplication.reset();
  };
  React.useEffect(() => {
    if (view === 'list' && countSelection) countListRef.current?.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
  }, [countSelection, view]);

  const componentsQuery = useQuery({
    queryKey: applicationId ? ['bom-components', applicationId] : ['bom-components'],
    queryFn: () => api.listBomComponentSummaries(applicationId),
    staleTime: 60_000,
  });
  const { data, isPending, isError } = componentsQuery;

  // Scope before facets, counts, grouping and dependency lookups. Never mutate the shared tenant query cache.
  const items = React.useMemo(() => applicationId
    ? [...new Map((data ?? []).filter(component => component.assetId === applicationId)
        .map(component => [component.componentId, component])).values()]
    : data ?? [], [applicationId, data]);


  const ecosystems = [...new Set(items.map(ecosystemOf))].sort();

  const filtered = items.filter((c) => {
    if (correlations.length && !correlations.includes(correlationLabel(c.correlationState))) return false;
    if (evidenceStates.length && !evidenceStates.includes(evidenceLabel(c.bomEvidenceState))) return false;
    if (eolStates.length && !eolStates.includes(eolLabel(c))) return false;
    if (query && !(c.packageName ?? '').toLowerCase().includes(query.toLowerCase())) return false;
    if (ecosystemFilter && ecosystemOf(c) !== ecosystemFilter) return false;
    if (riskFilter && c.riskLevel !== riskFilter) return false;
    if (licenseFilter !== null && (c.license?.trim() ?? '') !== licenseFilter) return false;
    if (bomTypeFilter && !c.bomTypes.includes(bomTypeFilter)) return false;
    if (widgetFilter === 'unmapped' && c.bomTypes.length > 0) return false;
    if (widgetFilter === 'vulnerable' && !isVulnerableComponent(c)) return false;
    if (widgetFilter === 'eol' && !c.isEol) return false;
    if (widgetFilter === 'expired-certificates' && c.expiredCertificate !== true) return false;
    return true;
  });

  // Group only within an ecosystem: identical names in npm and Maven are distinct packages.
  const groups = new Map<string, BomComponentSummaryItem[]>();
  for (const component of filtered) {
    const key = componentIdentity(component);
    groups.set(key, [...(groups.get(key) ?? []), component]);
  }
  const grouped = [...groups.values()];
  const totalPages = Math.ceil(grouped.length / PAGE_SIZE);
  const paginated = grouped.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  const hasFilters = correlations.length > 0 || evidenceStates.length > 0 || eolStates.length > 0 || query || ecosystemFilter || riskFilter || bomTypeFilter || licenseFilter !== null || widgetFilter !== 'all';

  const resetPage = () => setPage(0);
  const clearFilters = () => {
    setQuery(''); setEcosystemFilter(''); setRiskFilter(''); setBomTypeFilter(''); setLicenseFilter(null); setWidgetFilter('all');
    setCorrelations([]); setEvidenceStates([]); setEolStates([]); resetPage();
  };
  // A report row replaces every list filter: the old ones are out of sight on the other tab, and the list must match the row.
  const openInList = (applyFilter: () => void) => { clearFilters(); applyFilter(); selectTab('components'); };

  if (view === 'app-detail' && selectedApp && applicationReturnView !== 'component-detail') {
    return (
      <ApplicationDetailPanel
        app={selectedApp}
        onBack={() => { setSelectedApp(null); setView(applicationReturnView); }}
      />
    );
  }

  if (view === 'cbom-detail' && selectedComponent) {
    return (
      <div className="page-grid ui2-inventory-family">
        <CbomComponentDetailPanel componentId={selectedComponent.componentId} applicationName={selectedComponent.assetName}
          backLabel={componentFromDependencies ? '← Back to dependency list' : undefined}
          onClose={() => { setSelectedComponent(null); setView('list'); }} />
      </div>
    );
  }

  if ((view === 'component-detail' || (view === 'app-detail' && applicationReturnView === 'component-detail')) && selectedComponent) {
    return (
      <>
      <div style={{ display: view === 'app-detail' ? 'none' : undefined }}>
      <BomComponentDetailPanel
        componentId={selectedComponent.componentId}
        seed={selectedComponent}
        backLabel={componentFromDependencies ? '← Back to dependency list' : undefined}
        initialVersion={initialComponentVersion}
        onClose={() => { setSelectedComponent(null); setView('list'); }}
        onSelectApp={(app) => { setSelectedApp(app); setApplicationReturnView('component-detail'); setView('app-detail'); }}
      />
      </div>
      {view === 'app-detail' && selectedApp && <ApplicationDetailPanel app={selectedApp} onBack={() => { setSelectedApp(null); setView('component-detail'); }} />}
      </>
    );
  }

  if (isPending) {
    return (
      <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
        <div className="loading-spinner" />
        <p className="panel-caption" style={{ marginTop: 12 }}>Loading BOM components…</p>
      </div>
    );
  }

  if (isError) {
    return (
      <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
        <AsyncSection
          state="error"
          errorMessage="Failed to load BOM components."
          onRetry={() => void componentsQuery.refetch()}
          retryLabel="Retry BOM components"
          retrying={componentsQuery.isFetching}
        />
      </div>
    );
  }

  return (
    <div className="page-grid ui2-inventory-family" style={{ gap: 0 }}>
      <div className="cbom-component-tabs bom-component-tabs" role="tablist" aria-label="BOM component sections">
        {BOM_TABS.map(item => (
          <button key={item.key} type="button" role="tab" id={`${tabsId}-${item.key}`} aria-selected={tab === item.key}
            aria-controls={`${tabsId}-panel`} className={tab === item.key ? 'active' : undefined} onClick={() => selectTab(item.key)}>
            {item.label}
          </button>
        ))}
      </div>

      {openApplication.isError && <p role="alert">Unable to open application details. Please try again.</p>}
      {openApplication.isPending && <p role="status">Loading application details…</p>}

      <div id={`${tabsId}-panel`} role="tabpanel" aria-labelledby={`${tabsId}-${tab}`}>
      {tab === 'reports' && <>
        <section className="panel crypto-reports" aria-label="Component reports">
          <div className="panel-header"><div>
            <h3>Component reports</h3>
            <span className="panel-caption">Licenses, ecosystems and BOM types. Select a row to open its components in the list.</span>
          </div></div>
          <div className="inventory-component-breakdowns">
            <LicenseBreakdown items={items} activeLicense={licenseFilter}
              onLicenseFilter={license => openInList(() => setLicenseFilter(license))} />
            <EcosystemBreakdown items={items} activeEcosystem={ecosystemFilter}
              onEcosystemFilter={eco => openInList(() => setEcosystemFilter(eco))} />
            <BomTypeBreakdown items={items} activeBomType={bomTypeFilter}
              onBomTypeFilter={type => openInList(() => setBomTypeFilter(type))} />
          </div>
        </section>
        <CryptoInventoryReports applicationId={applicationId} view={reportsView} onViewChange={setReportsView}
          onApplication={id => openApplication.mutate(id)} onComponent={id => { const item = items.find(c => c.componentId === id); if (item) openComponent(item); }} />
      </>}

      {tab === 'components' && <>
      <WidgetRow
        items={items}
        activeFilter={widgetFilter}
        // Widget cards are authoritative "jump to this view" actions: clear the secondary facet filters so a
        // stale selection can't silently intersect with the card's filter and make the click look like a no-op.
        onFilter={(f) => { clearFilters(); setWidgetFilter(f); }}
      />

      <div className="panel">
        <div className="panel-header">
          <div>
            <h3>BOM Components</h3>
            <span className="panel-caption">
              {applicationId ? 'Application components across SBOM, CBOM, and AI BOM documents — with correlation and risk status' : 'All components across SBOM, CBOM, and AI BOM documents — with correlation and risk status'}
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', gap: 10, padding: '0 0 14px', flexWrap: 'wrap' }}>
          <input
            type="text"
            className="filter-input"
            placeholder="Filter component name…"
            value={query}
            onChange={(e) => { setQuery(e.target.value); resetPage(); }}
            style={{ flex: '0 1 280px', width: 280, minWidth: 180, maxWidth: '100%' }}
          />
          <select aria-label="Ecosystem filter" className="filter-input" style={{ width: 'auto' }} value={ecosystemFilter}
            onChange={(e) => { setEcosystemFilter(e.target.value); resetPage(); }}>
            <option value="">All ecosystems</option>
            {ecosystems.map((eco) => (
              <option key={eco} value={eco}>{eco}</option>
            ))}
          </select>
          <select aria-label="Risk level filter" className="filter-input" style={{ width: 'auto' }} value={riskFilter}
            onChange={(e) => { setRiskFilter(e.target.value); resetPage(); }}>
            <option value="">All risk levels</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="NONE">None</option>
          </select>
          <select aria-label="BOM type filter" className="filter-input" style={{ width: 'auto' }} value={bomTypeFilter}
            onChange={(e) => { setBomTypeFilter(e.target.value); resetPage(); }}>
            <option value="">All BOM types</option>
            <option value="SBOM">SBOM</option>
            <option value="AI_BOM">AI BOM</option>
            <option value="CBOM">CBOM</option>
            <option value="VENDOR">Vendor</option>
          </select>
          {licenseFilter !== null && <button type="button" className="btn btn-secondary btn-sm" onClick={() => { setLicenseFilter(null); resetPage(); }}>
            License: {licenseFilter || 'Not declared'} ×
          </button>}
          {hasFilters && (
            <button type="button" className="btn btn-secondary btn-sm"
              onClick={clearFilters}>
              Clear filters
            </button>
          )}
        </div>

        <div className="panel-caption" style={{ padding: '0 0 8px', fontSize: 11 }}>
          Showing {Math.min(page * PAGE_SIZE + 1, grouped.length)}–{Math.min((page + 1) * PAGE_SIZE, grouped.length)} of {grouped.length} components{filtered.length !== grouped.length && ` · ${filtered.length.toLocaleString()} inventory rows across versions and applications`}
        </div>

        {items.length === 0 ? (
          <div className="empty-state">
            <p>No components found. Ingest a BOM for an APPLICATION asset to see components here.</p>
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table bom-components-table" style={{ tableLayout: 'auto', minWidth: 1500 }}>
              <thead>
                <tr>
                  <th>Component</th>
                  <th>Version</th>
                  <th>Ecosystem</th>
                  <th>BOM Types</th>
                  <th>Applications</th>
                  <th title="Distinct direct dependencies declared in active BOMs">Dependencies</th>
                  <th>Risk</th>
                  <th>CVEs</th>
                  <th>Findings</th>
                  <th><ColumnFilter label="Correlation" options={['Applicable','No match','Not evaluated','Unknown','Document link']} selected={correlations} onChange={values => { setCorrelations(values); resetPage(); }} /></th>
                  <th><ColumnFilter label="BOM Evidence" options={['Supported','Conflicting','Withdrawn','Unknown']} selected={evidenceStates} onChange={values => { setEvidenceStates(values); resetPage(); }} /></th>
                  <th><ColumnFilter label="EOL" options={['EOL','Not EOL','Unknown']} selected={eolStates} onChange={values => { setEolStates(values); resetPage(); }} /></th>
                  <th>License</th>
                </tr>
              </thead>
              <tbody>
                {paginated.map((members) => {
                  const rank = (level: string) => ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].indexOf(level);
                  const representative = members.reduce((left, right) => rank(right.riskLevel) > rank(left.riskLevel) ? right : left);
                  const maximum = (key: 'totalCveCount' | 'criticalCveCount' | 'highCveCount' | 'findingCount' | 'criticalFindingCount' | 'highFindingCount') => Math.max(...members.map(member => member[key]));
                  const correlationPriority = ['APPLICABLE', 'UNKNOWN', 'NOT_EVALUATED', 'UNCHECKED', 'DOCUMENT_LINK', 'NOT_APPLICABLE', 'NO_MATCH'];
                  const c = { ...representative,
                    bomTypes: [...new Set(members.flatMap(member => member.bomTypes))],
                    license: [...new Set(members.map(member => member.license).filter(Boolean))].join(', ') || null,
                    isEol: members.some(member => member.isEol),
                    eolDate: members.some(member => member.isEol) ? members.filter(member => member.isEol && member.eolDate).map(member => member.eolDate!).sort()[0] ?? null : members.every(member => eolLabel(member) === 'Not EOL') ? members.map(member => member.eolDate!).sort()[0] ?? null : null,
                    bomEvidenceState: members.find(member => member.bomEvidenceState === 'CONFLICTING')?.bomEvidenceState ?? (new Set(members.map(member => member.bomEvidenceState)).size === 1 ? representative.bomEvidenceState : 'LEGACY_UNKNOWN'),
                    correlationState: [...members].sort((a, b) => correlationPriority.indexOf(a.correlationState) - correlationPriority.indexOf(b.correlationState))[0].correlationState,
                    totalCveCount: maximum('totalCveCount'), criticalCveCount: maximum('criticalCveCount'), highCveCount: maximum('highCveCount'),
                    findingCount: maximum('findingCount'), criticalFindingCount: maximum('criticalFindingCount'), highFindingCount: maximum('highFindingCount'),
                  };
                  const versions = [...new Map(members.map(member => [member.purl ?? member.version ?? member.componentId, member])).values()];
                  const appCount = new Set(members.map(member => member.assetId).filter(Boolean)).size;
                  const dependencies = new Set(members.flatMap(member => member.directDependencyKeys ?? []));
                  return (
                    <React.Fragment key={c.componentId}>
                      <tr
                        style={{ cursor: 'pointer' }}
                        onClick={() => { openComponent(representative); }}
                      >
                        <td>
                          <button type="button" className="btn-link" style={{ fontWeight: 600 }} onClick={event => { event.stopPropagation(); openComponent(representative); }}>{c.packageName}</button>
                          {versions.length === 1 && c.purl && <div className="panel-caption mono" style={{ fontSize: 10 }}>{c.purl}</div>}
                        </td>
                        <td className="mono">{versions.map(version => <div key={version.componentId}><button type="button" className="btn-link" onClick={event => { event.stopPropagation(); openComponent(version, false, true); }}>{version.version ?? '—'}</button></div>)}</td>
                        <td>
                          {c.ecosystem
                            ? <span className="status-pill status-auto_closed">{c.ecosystem}</span>
                            : <span className="panel-caption">—</span>}
                        </td>
                        <td>
                          <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                            {c.bomTypes.length > 0
                              ? c.bomTypes.map((t) => <BomTypeTag key={t} type={t} />)
                              : <BomTypeTag type="UNMAPPED" />}
                          </div>
                        </td>
                        <td title={[...new Set(members.map(member => member.assetName))].join(', ')}><button type="button" className="btn-link" aria-label={`Show ${appCount} applications for ${c.packageName}`} onClick={event => { event.stopPropagation(); showCountList('applications', members); }}>{appCount}</button></td>
                        <td title="Distinct direct dependencies declared in active BOMs">{members.every(member => member.directDependencyKeys !== undefined) ? <button type="button" className="btn-link" aria-label={`Show ${dependencies.size} dependencies for ${c.packageName}`} onClick={event => { event.stopPropagation(); showCountList('dependencies', members); }}>{dependencies.size}</button> : '—'}</td>
                        <td><RiskPill level={c.riskLevel} /></td>
                        <td title="Highest applicable CVE count among the grouped versions and applications">
                          {c.totalCveCount > 0
                            ? <span style={{ fontWeight: 600, color: c.criticalCveCount > 0 ? 'var(--dp-critical)' : c.highCveCount > 0 ? 'var(--dp-high)' : 'var(--dp-text)' }}>{c.totalCveCount}</span>
                            : <span className="panel-caption">—</span>}
                        </td>
                        <td title="Highest finding counts among the grouped versions and applications">
                          <FindingSeverityChips
                            critical={c.criticalFindingCount}
                            high={c.highFindingCount}
                            other={Math.max(0, ...members.map(member => member.findingCount - member.criticalFindingCount - member.highFindingCount))}
                          />
                        </td>
                        <td><CorrelationPill state={c.correlationState} /></td>
                        <td><EvidencePill state={c.bomEvidenceState} /></td>
                        <td>
                          {c.isEol ? (
                            <div>
                              <span className="status-pill status-failure">EOL</span>
                              {c.eolDate && <div className="panel-caption" style={{ fontSize: 10 }}>{c.eolDate}</div>}
                            </div>
                          ) : <span className="panel-caption">{eolLabel(c)}</span>}
                        </td>
                        <td>{c.license ?? '—'}</td>
                      </tr>
                      {countSelection && members.some(member => countSelection.members.some(selected => selected.componentId === member.componentId)) && (() => {
                        const members = countSelection.members;
                        const search = countQuery.trim().toLowerCase();
                        const applications = [...new Map(members.filter(member => member.assetId).map(member => [member.assetId, member])).values()];
                        const dependencies = [...new Set(members.flatMap(member => member.directDependencyKeys ?? []))].map(key => {
                          const sources = members.filter(member => member.directDependencyKeys?.includes(key));
                          const component = items.find(item => (item.purl === key || item.componentId === key) && sources.some(source => source.assetId === item.assetId));
                          return { key, component, sources };
                        });
                        const applicationRows = applications.filter(app => `${app.assetName} ${app.assetId}`.toLowerCase().includes(search));
                        const dependencyRows = dependencies.filter(({ key, component }) => `${component?.packageName ?? ''} ${component?.version ?? ''} ${key}`.toLowerCase().includes(search));
                        const isApplications = countSelection.kind === 'applications';
                        const total = isApplications ? applications.length : dependencies.length;
                        const count = isApplications ? applicationRows.length : dependencyRows.length;
                        return <tr><td colSpan={13}><section className="panel" ref={countListRef} aria-label={`${isApplications ? 'Applications' : 'Dependencies'} for ${countSelection.name}`} style={{ margin: 0, scrollMarginTop: 100 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
                            <h3>{isApplications ? 'Applications' : 'Dependencies'} — {countSelection.name}</h3>
                            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setCountSelection(null)}>Close list</button>
                          </div>
                          <input className="filter-input" aria-label={isApplications ? 'Filter selected applications' : 'Filter selected dependencies'} placeholder={isApplications ? 'Filter applications…' : 'Filter dependencies…'} value={countQuery} onChange={event => setCountQuery(event.target.value)} />
                          {isApplications && openApplication.isPending && <p className="panel-caption" role="status">Loading application details…</p>}
                          {isApplications && openApplication.isError && <p role="alert">{openApplication.error instanceof Error ? openApplication.error.message : 'Unable to load application details. Try again.'}</p>}
                          <p className="panel-caption">Showing {count} of {total} {isApplications ? 'applications' : 'direct dependencies'}</p>
                          <div className="table-scroll"><table className="data-table">
                            <thead><tr>{isApplications ? <><th>Application</th><th>Versions</th><th>BOM Types</th></> : <><th>Component</th><th>Version</th><th>Used by versions</th></>}</tr></thead>
                            <tbody>{isApplications ? applicationRows.map(app => {
                              const appMembers = members.filter(member => member.assetId === app.assetId);
                              return <tr key={app.assetId}><td><button type="button" className="btn-link" disabled={openApplication.isPending} onClick={() => openApplication.mutate(app.assetId)}>{app.assetName}</button></td><td>{[...new Set(appMembers.map(member => member.version ?? '—'))].join(', ')}</td><td>{[...new Set(appMembers.flatMap(member => member.bomTypes))].map(type => <BomTypeTag key={type} type={type} />)}</td></tr>;
                            }) : dependencyRows.map(({ key, component, sources }) => <tr key={key}>
                              <td style={{ overflowWrap: 'anywhere' }}>{component ? <button type="button" className="btn-link" onClick={() => { openComponent(component, true); }}>{component.packageName}</button> : key}</td>
                              <td>{component?.version ?? '—'}</td><td>{[...new Set(sources.map(source => source.version ?? '—'))].join(', ')}</td>
                            </tr>)}</tbody>
                          </table></div>
                          {count === 0 && <p className="panel-caption">{search ? 'No results match this filter.' : isApplications ? 'No applications recorded.' : 'No direct dependencies declared in active BOMs.'}</p>}
                        </section></td></tr>;
                      })()}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {filtered.length === 0 && items.length > 0 && (
          <div className="empty-state"><p>No components match the current filters.</p></div>
        )}

        {totalPages > 1 && (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 16, borderTop: '1px solid var(--dp-border)' }}>
            <span className="panel-caption" style={{ fontSize: 12 }}>
              Page {page + 1} of {totalPages}
            </span>
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={page === 0}
                onClick={() => setPage(p => p - 1)}
              >
                ← Prev
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={page >= totalPages - 1}
                onClick={() => setPage(p => p + 1)}
              >
                Next →
              </button>
            </div>
          </div>
        )}
      </div>
      </>}
      </div>
    </div>
  );
}
