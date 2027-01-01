import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { api, type BomComponentSummaryItem } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { BreakdownBars, type BreakdownRow } from './BreakdownBars';
import { ecosystemOf } from './componentIdentity';
import { FrameworkCoverageCard } from './FrameworkCoverage';
import { buildReportCards, type ReportGroup } from './cryptoReportModel';

/** The list a report row opens: applications by readiness, library coverage or framework alignment, or components by one filter. */
export type BomReportTarget =
  | { kind: 'applications'; filter: 'readiness' | 'library' | 'framework'; key: string }
  | { kind: 'license' | 'ecosystem' | 'bomType'; key: string }
  | { kind: 'report'; label: string; componentIds: string[] };

type Card = {
  id: string; group: ReportGroup; title: string; caption: string; emptyText?: string; unit: string; total: number;
  rows: BreakdownRow[]; target: (key: string) => BomReportTarget;
};

const GROUPS: { id: ReportGroup; title: string }[] = [
  { id: 'inventory', title: 'What is in your BOMs' },
  { id: 'risk', title: 'Quantum risk and readiness' },
  { id: 'detail', title: 'Algorithms, keys and evidence' },
];
const BOM_TYPES: Record<string, string> = { SBOM: 'SBOM', AI_BOM: 'AI BOM', CBOM: 'CBOM', VENDOR: 'Vendor' };

function inventoryCards(items: BomComponentSummaryItem[], singleApplication: boolean): Card[] {
  const card = (kind: 'license' | 'ecosystem' | 'bomType', title: string, caption: string,
    keysOf: (item: BomComponentSummaryItem) => string[], labelOf: (key: string) => string): Card => {
    const groups = new Map<string, { count: number; applications: Set<string> }>();
    for (const item of items) for (const key of keysOf(item)) {
      const group = groups.get(key) ?? { count: 0, applications: new Set<string>() };
      group.count += 1;
      group.applications.add(item.assetId ?? item.assetName);
      groups.set(key, group);
    }
    const rows = [...groups].map(([key, group]) => ({ key, label: labelOf(key), count: group.count,
      applications: singleApplication ? undefined : group.applications.size }))
      .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
    return { id: kind, group: 'inventory', title, caption, unit: 'component', total: items.length, rows, emptyText: 'No components.', target: key => ({ kind, key }) };
  };
  return [
    card('bomType', 'BOM types', 'Components by BOM; one can be in several', item => item.bomTypes, key => BOM_TYPES[key] ?? key),
    card('ecosystem', 'Ecosystems', 'Components by package ecosystem', item => [ecosystemOf(item)], key => key),
    card('license', 'Licenses', 'Components by declared license', item => [item.license?.trim() ?? ''], key => key || 'Not declared'),
  ];
}

/** Every BOM report in one section. Rows never expand here: each opens the list that holds what it counts. */
export function BomReports({ items, applicationId, onOpen }: {
  items: BomComponentSummaryItem[]; applicationId?: string; onOpen: (target: BomReportTarget) => void;
}) {
  const singleApplication = Boolean(applicationId);
  const query = useQuery({ queryKey: ['crypto-inventory-reports', applicationId], queryFn: () => api.getCryptoInventoryReports(applicationId), staleTime: 60_000 });
  const data = query.data;
  const cards = React.useMemo((): Card[] => [
    ...inventoryCards(items, singleApplication),
    ...(data ? buildReportCards(data, singleApplication) : []).map((card): Card => ({ ...card, target: key => {
      if (card.unit === 'application') return { kind: 'applications', filter: card.id === 'libraries' ? 'library' : 'readiness', key };
      const row = card.rows.find(entry => entry.key === key)!;
      return { kind: 'report', label: `${card.title}: ${row.label}`, componentIds: row.components.map(component => component.id) };
    } })),
  ], [items, data, singleApplication]);

  return <section className="panel bom-reports" aria-label="BOM reports">
    <div className="panel-header"><div>
      <h3>BOM reports</h3>
      <span className="panel-caption">
        Select a row to open its list. Percentages are the share of each card's total.
        {data && ` Updated ${new Date(data.generatedAt).toLocaleString()}.`}
      </span>
    </div></div>
    {GROUPS.map(group => {
      const members = cards.filter(card => card.group === group.id);
      // Alignment is decided for a whole application, so like readiness it is left out inside one.
      const frameworks = group.id === 'risk' && !singleApplication;
      return (members.length > 0 || frameworks) && <div key={group.id} role="group" aria-label={group.title}>
        <h4 className="bom-reports-group">{group.title}</h4>
        <div className="bom-reports-grid">
          {frameworks && <FrameworkCoverageCard onOpen={key => onOpen({ kind: 'applications', filter: 'framework', key })} />}
          {members.map(card => <section className="panel" key={card.id} aria-label={card.title}>
            <div className="panel-header"><div><h5>{card.title}</h5><span className="panel-caption">{card.caption}</span></div></div>
            <BreakdownBars rows={card.rows} total={card.total} unit={card.unit} labelPrefix={`${card.title}, `} emptyText={card.emptyText}
              onSelect={key => onOpen(card.target(key))} />
          </section>)}
        </div>
      </div>;
    })}
    {query.isPending && <p role="status" className="panel-caption">Loading cryptography reports…</p>}
    {query.isError && !data && <AsyncSection state="error" errorMessage="Cryptography reports could not be loaded." onRetry={() => void query.refetch()}
      retryLabel="Retry cryptography reports" retrying={query.isFetching} />}
  </section>;
}
