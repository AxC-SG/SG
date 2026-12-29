import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { api, type CryptoLibraryStatus, type PqcState } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { SegmentedControl } from '../../components/SegmentedControl';
import { LibraryStatusCell, PqcStatePill } from '../cbom/readiness/ReadinessParts';
import { PQC_STATE_LABELS } from '../cbom/labels';
import { BreakdownBars } from './BreakdownBars';
import {
  applicationsOf, assetSummary, buildReportCards, keyStrength, label, nextStep, purposeLabel, QUANTUM_CLASSES,
  type CryptoReportApplication, type CryptoReportComponent, type CryptoReportsView, type ReportBasis,
} from './cryptoReportModel';

const PAGE_SIZE = 50;
const ASSET_CARD = 'assets';
const GROUPS = [
  { id: 'risk', title: 'Risk and readiness' },
  { id: 'inventory', title: 'Inventory and evidence' },
] as const;

export function CryptoInventoryReports({ applicationId, view, onViewChange, onComponent, onApplication }: {
  applicationId?: string; view: CryptoReportsView; onViewChange: (view: CryptoReportsView) => void;
  onComponent: (id: string) => void; onApplication: (id: string) => void;
}) {
  const { expanded, selected } = view;
  // One application makes "how many applications" meaningless, so its page counts declarations.
  const basis: ReportBasis = applicationId ? 'declarations' : view.basis;
  const query = useQuery({ queryKey: ['crypto-inventory-reports', applicationId], queryFn: () => api.getCryptoInventoryReports(applicationId), enabled: expanded, staleTime: 60_000 });
  const data = query.data;
  const cards = React.useMemo(() => data ? buildReportCards(data, basis, Boolean(applicationId)) : [], [data, basis, applicationId]);
  const assets = React.useMemo(() => data ? assetSummary(data) : [], [data]);

  const select = (card: string, row: string) => onViewChange({
    ...view, selected: selected?.card === card && selected.row === row ? null : { card, row },
  });
  const drill = (() => {
    if (!selected || !data) return null;
    if (selected.card === ASSET_CARD) {
      const asset = assets.find(entry => entry.type === selected.row);
      return asset ? { title: `Declared assets: ${asset.text}`, components: asset.components, applications: applicationsOf(data, asset.components) } : null;
    }
    const card = cards.find(entry => entry.id === selected.card);
    const row = card?.rows.find(entry => entry.key === selected.row);
    return card && row ? { title: `${card.title}: ${row.label}`, components: row.components, applications: row.applications } : null;
  })();

  return <section className="panel crypto-reports" aria-label="Cryptography reports">
    <div className="panel-header">
      <div>
        <h3>Cryptography reports</h3>
        <span className="panel-caption">Quantum risk, readiness, keys, certificates and evidence gaps from active CBOMs</span>
      </div>
      <button type="button" className="btn btn-secondary" aria-expanded={expanded} onClick={() => onViewChange({ ...view, expanded: !expanded })}>{expanded ? 'Hide reports' : 'Show reports'}</button>
    </div>
    {expanded && query.isPending && <p role="status" className="panel-caption">Loading cryptography reports…</p>}
    {expanded && query.isError && !data && <AsyncSection state="error" errorMessage="Reports could not be loaded." onRetry={() => void query.refetch()}
      retryLabel="Retry reports" retrying={query.isFetching} />}
    {expanded && data && <>
      <div className="crypto-reports-toolbar">
        <div className="crypto-reports-assets" role="group" aria-label="Declared assets">
          {assets.map(asset => <button type="button" key={asset.type} className="btn btn-secondary btn-sm"
            aria-pressed={selected?.card === ASSET_CARD && selected.row === asset.type} onClick={() => select(ASSET_CARD, asset.type)}>{asset.text}</button>)}
          {assets.length === 0 && <span className="panel-caption">No cryptographic assets declared.</span>}
        </div>
        {!applicationId && <div className="crypto-reports-basis"><span className="panel-caption">Count by</span>
          <SegmentedControl<ReportBasis> ariaLabel="Count reports by" value={basis} onChange={next => onViewChange({ ...view, basis: next })}
            options={[{ value: 'applications', label: 'Applications' }, { value: 'declarations', label: 'Declarations' }]} /></div>}
      </div>
      <p className="panel-caption">
        {basis === 'applications'
          ? `Each bar is the share of the ${data.applications.length} applications in scope. One application can appear in several rows.`
          : `Each bar is the share of the declarations in its card.${applicationId ? '' : ' Readiness and library coverage still count applications.'}`}
        {' '}Select a row for details. Updated {new Date(data.generatedAt).toLocaleString()}.
      </p>
      {GROUPS.map(group => <div key={group.id} role="group" aria-label={group.title}>
        <h4 className="crypto-reports-group">{group.title}</h4>
        <div className="crypto-reports-grid">
          {cards.filter(card => card.group === group.id).map(card => <section className="panel" key={card.id} aria-label={card.title}>
            <div className="panel-header"><div><h4>{card.title}</h4><span className="panel-caption">{card.caption}</span></div></div>
            <BreakdownBars rows={card.rows} total={card.total} unit={card.unit} labelPrefix={`${card.title}, `} emptyText={card.emptyText}
              activeKey={selected?.card === card.id ? selected.row : null} onSelect={row => select(card.id, row)} />
          </section>)}
        </div>
      </div>)}
      {drill && selected && <ReportDetails key={`${selected.card}/${selected.row}`} {...drill} onClose={() => onViewChange({ ...view, selected: null })}
        onComponent={onComponent} onApplication={onApplication} />}
    </>}
  </section>;
}

function ReportDetails({ title, components, applications, onClose, onComponent, onApplication }: {
  title: string; components: CryptoReportComponent[]; applications: CryptoReportApplication[];
  onClose: () => void; onComponent: (id: string) => void; onApplication: (id: string) => void;
}) {
  const [search, setSearch] = React.useState('');
  const [page, setPage] = React.useState(0);
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => { ref.current?.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' }); }, []);
  const needle = search.trim().toLowerCase();
  const rows = needle ? components.filter(c => [c.application, c.name, c.source_document].some(value => value?.toLowerCase().includes(needle))) : components;
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  return <div className="panel crypto-reports-details" ref={ref} role="region" aria-label="Report details">
    <div className="panel-header">
      <h4>{title}</h4>
      <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>Close details</button>
    </div>
    <h5>Applications ({applications.length})</h5>
    <div className="table-scroll crypto-reports-table"><table className="data-table">
      <thead><tr><th>Application</th><th>Readiness</th><th>Library coverage</th><th>Confidence</th><th>Blockers</th><th>Next step</th><th>Assessed</th></tr></thead>
      <tbody>{applications.map(a => <tr key={a.id}>
        <td><button type="button" className="btn-link" onClick={() => onApplication(a.id)}>{a.name}</button></td>
        <td><PqcStatePill state={a.state in PQC_STATE_LABELS ? a.state as PqcState : null} /></td>
        <td>{a.library_status ? <LibraryStatusCell status={a.library_status as CryptoLibraryStatus} /> : 'Not assessed'}</td>
        <td>{a.confidence == null ? '—' : `${a.confidence}%`}</td>
        <td>{a.blocker_count ?? '—'}</td>
        <td>{nextStep(a)}</td>
        <td>{a.assessed_at ? new Date(a.assessed_at).toLocaleString() : '—'}</td>
      </tr>)}</tbody>
    </table></div>
    <h5>Declarations ({components.length.toLocaleString()})</h5>
    {components.length === 0 ? <p className="panel-caption">These applications have no CBOM declarations.</p> : <>
      <input type="text" className="filter-input" aria-label="Filter report components" placeholder="Filter application, component or source…" value={search}
        onChange={event => { setSearch(event.target.value); setPage(0); }} />
      <div className="table-scroll crypto-reports-table"><table className="data-table">
        <thead><tr><th>Component</th><th>Application</th><th>Type</th><th>Purpose</th><th>Quantum risk</th><th>Algorithm</th><th>Size or curve</th><th>Expiry</th><th>Source BOM</th></tr></thead>
        <tbody>{rows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map(c => <tr key={c.id}>
          <td><button type="button" className="btn-link" onClick={() => onComponent(c.id)}>{c.name}</button></td>
          <td><button type="button" className="btn-link" onClick={() => onApplication(c.application_id)}>{c.application}</button></td>
          <td>{label(c.asset_type === 'RELATED_CRYPTO_MATERIAL' ? c.component_type ?? c.asset_type : c.asset_type)}</td>
          <td>{c.crypto_function_class || c.primitive ? purposeLabel(c.crypto_function_class || c.primitive!) : '—'}</td>
          <td>{c.asset_type === 'LIBRARY' ? '—' : QUANTUM_CLASSES[c.quantum_class ?? 'UNKNOWN']?.label ?? label(c.quantum_class)}</td>
          <td>{c.algorithm_name ?? (c.asset_type === 'ALGORITHM' ? c.algorithm_family ?? c.name : '—')}</td>
          <td>{keyStrength(c) ?? '—'}</td>
          <td>{c.not_after ?? '—'}</td>
          <td>{c.source_document ?? '—'}</td>
        </tr>)}</tbody>
      </table></div>
      {rows.length === 0 && <p className="panel-caption">No declarations match this filter.</p>}
      {pages > 1 && <div className="crypto-reports-pager">
        <button type="button" className="btn btn-secondary btn-sm" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
        <span className="panel-caption">Page {page + 1} of {pages}</span>
        <button type="button" className="btn btn-secondary btn-sm" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next</button>
      </div>}
      <p className="panel-caption">Declarations come from CBOMs. They are not proof of runtime use.</p>
    </>}
  </div>;
}
