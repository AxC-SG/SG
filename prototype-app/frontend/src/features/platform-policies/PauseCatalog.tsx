import React from 'react';
import type { UseQueryResult } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { AsyncSection } from '../../components/AsyncSection';
import { catalogStatusClass, type CatalogStatus } from '../ai-security/catalogStatus';
import { formatLabel, severityClassName } from '../cve-workbench/formatting';
import { LastChange, type PauseChange } from './LastChange';
import { usePauseForAllTenants, type Pausable } from './usePauseForAllTenants';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const STATUS_COLOR: Record<CatalogStatus, string> = {
  LIVE: 'var(--dp-success)', PAUSED: 'var(--dp-warning)', DRAFT: 'var(--dp-accent)', RETIRED: 'var(--dp-critical)',
};

export type CatalogRow = {
  paused: boolean;
  /** Every status the row shows; it is counted and filtered by each of them. */
  statuses: CatalogStatus[];
  lastChange: PauseChange | null;
  /** Shown under the name. */
  caption: string;
  searchText: string;
};

type Props<T> = {
  label: string;
  caption: string;
  searchPlaceholder: string;
  query: UseQueryResult<T[]>;
  pausable: Pausable<T>;
  statuses: CatalogStatus[];
  row: (item: T) => CatalogRow;
  /** The name cell; plain text when there is no page to open. */
  name?: (item: T) => React.ReactNode;
  /** Dropdowns after severity. */
  filters: Array<{ key: string; label: string; all: string; options: Array<{ value: string; label: string }>; matches: (item: T, value: string) => boolean }>;
  columns: Array<{ header: string; cell: (item: T) => React.ReactNode }>;
};

/** A list the platform owner filters, selects from and pauses for every tenant. Filters live in the address. */
export function PauseCatalog<T>({ label, caption, searchPlaceholder, query, pausable, statuses, row, name, filters, columns }: Props<T>) {
  const { noun: [one, many], describe } = pausable;
  const [params, setParams] = useSearchParams();
  const filterKeys = ['q', 'status', 'severity', ...filters.map((filter) => filter.key)];
  const value = (key: string) => params.get(key) ?? '';
  const update = (keys: string[], next: string) => {
    const changed = new URLSearchParams(params);
    keys.forEach((key) => { if (next) changed.set(key, next); else changed.delete(key); });
    setParams(changed, { replace: true });
  };
  const clearFilters = () => update(filterKeys, '');
  const status = value('status');
  const severity = value('severity');
  const search = value('q').trim().toLowerCase();

  // What needs attention first: paused, then by severity; withdrawn last.
  const all = (query.data ?? []).map((item) => ({ item, ...describe(item), ...row(item) }));
  const rank = (entry: CatalogRow) => entry.statuses.includes('RETIRED') ? 2 : entry.paused ? 0 : 1;
  const rows = all.filter((entry) => (!status || entry.statuses.some((shown) => shown === status))
    && (!severity || entry.severity === severity)
    && `${entry.name} ${entry.id} ${entry.searchText}`.toLowerCase().includes(search)
    && filters.every((filter) => !value(filter.key) || filter.matches(entry.item, value(filter.key))))
    .sort((left, right) => rank(left) - rank(right)
      || SEVERITIES.indexOf(left.severity) - SEVERITIES.indexOf(right.severity)
      || left.name.localeCompare(right.name));

  // A selection belongs to the filters it was made under, so an action never reaches a row that is out of sight.
  const [selection, setSelection] = React.useState<{ filters: string; ids: string[] }>({ filters: '', ids: [] });
  const applied = params.toString();
  const selectedIds = new Set(selection.filters === applied ? selection.ids : []);
  const select = (ids: string[]) => setSelection({ filters: applied, ids });
  const selectable = rows.filter((entry) => !entry.statuses.includes('RETIRED'));
  const selected = selectable.filter((entry) => selectedIds.has(entry.id));
  const running = selected.filter((entry) => !entry.paused).map((entry) => entry.item);
  const paused = selected.filter((entry) => entry.paused).map((entry) => entry.item);
  const allSelected = selectable.length > 0 && selected.length === selectable.length;
  const pause = usePauseForAllTenants(pausable, () => select([]));

  const widgets = [
    { value: '', label: 'All', count: all.length, color: 'var(--dp-text-3)' },
    ...statuses.map((shown) => ({ value: shown as string, label: formatLabel(shown), count: all.filter((entry) => entry.statuses.includes(shown)).length, color: STATUS_COLOR[shown] })),
  ];

  return (
    <section className="panel policy-catalog-panel" aria-label={label}>
      <div className="panel-header policy-catalog-header">
        <p className="panel-caption">{caption}</p>
        <span className="policy-results-count">{rows.length} of {all.length} {many}</span>
      </div>
      {pause.notice}
      <div className="fpl-kpi-grid policy-status-widgets" role="group" aria-label="Status">
        {widgets.map((widget) => (
          <button key={widget.value} type="button" className="fpl-kpi-card" style={{ '--kpi-color': widget.color } as React.CSSProperties}
            aria-pressed={status === widget.value}
            onClick={() => update(['status'], status === widget.value ? '' : widget.value)}>
            <strong className="fpl-kpi-num">{query.data ? widget.count.toLocaleString() : '—'}</strong>{' '}
            <span className="fpl-kpi-label">{widget.label}</span>
          </button>
        ))}
      </div>
      <div className="policy-filter-bar" role="group" aria-label={`${label} filters`}>
        <label className="policy-search"><span>Find {one}</span><input value={value('q')} onChange={(event) => update(['q'], event.target.value)} placeholder={searchPlaceholder} /></label>
        <label>Severity <select value={severity} onChange={(event) => update(['severity'], event.target.value)}>
          <option value="">All severities</option>{SEVERITIES.map((option) => <option key={option} value={option}>{formatLabel(option)}</option>)}
        </select></label>
        {filters.map((filter) => (
          <label key={filter.key}>{filter.label} <select value={value(filter.key)} onChange={(event) => update([filter.key], event.target.value)}>
            <option value="">{filter.all}</option>{filter.options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select></label>
        ))}
        {filterKeys.some((key) => value(key)) ? <button type="button" className="btn btn-secondary btn-sm" onClick={clearFilters}>Clear filters</button> : null}
      </div>
      {rows.length === 0 ? (
        <AsyncSection
          state={all.length > 0 ? 'filtered-empty' : query.isPending ? 'pending' : query.isError ? 'error' : 'empty'}
          loadingLabel={`Loading ${many}…`}
          errorMessage={`The ${many} could not be loaded.`}
          onRetry={() => void query.refetch()}
          retrying={query.isFetching}
          emptyMessage={`There are no ${many} yet.`}
          filteredEmptyMessage={`No ${many} match the selected filters.`}
          onClearFilters={clearFilters}
        />
      ) : (
        <>
          <div className="bulk-selection-row" role="group" aria-label={`Selected ${many}`}>
            <button type="button" className="btn btn-secondary btn-sm" disabled={running.length === 0 || pause.isPending} onClick={() => pause.request(running, true)}>
              Pause{running.length > 0 ? ` ${running.length}` : ''}
            </button>
            <button type="button" className="btn btn-secondary btn-sm" disabled={paused.length === 0 || pause.isPending} onClick={() => pause.request(paused, false)}>
              Resume{paused.length > 0 ? ` ${paused.length}` : ''}
            </button>
            <span className="policy-results-count" role="status">
              {selected.length === 0 ? `Select ${many} to pause or resume them.` : `${selected.length} ${selected.length === 1 ? one : many} selected`}
            </span>
            {selected.length > 0 ? <button type="button" className="btn btn-ghost btn-sm" onClick={() => select([])}>Clear selection</button> : null}
          </div>
          <div className="table-scroll policy-catalog-table" role="region" aria-label={`${label} table`} tabIndex={0}>
            <table className="data-table policy-catalog-list">
              <thead>
                <tr>
                  <th>
                    <input type="checkbox" className="ai-policy-select-checkbox" aria-label={`Select all listed ${many}`} checked={allSelected} disabled={selectable.length === 0}
                      ref={(element) => { if (element) element.indeterminate = selected.length > 0 && !allSelected; }}
                      onChange={(event) => select(event.target.checked ? selectable.map((entry) => entry.id) : [])} />
                  </th>
                  <th>{formatLabel(one)}</th><th>Severity</th><th>Status</th><th>Last change</th>
                  {columns.map((column) => <th key={column.header}>{column.header}</th>)}
                </tr>
              </thead>
              <tbody>
                {rows.map((entry) => (
                  <tr key={entry.id} className={`policy-catalog-row${selectedIds.has(entry.id) ? ' active' : ''}`}>
                    <td>
                      <input type="checkbox" className="ai-policy-select-checkbox" aria-label={`Select ${entry.name}`} checked={selectedIds.has(entry.id)} disabled={entry.statuses.includes('RETIRED')}
                        onChange={(event) => select(event.target.checked ? [...selectedIds, entry.id] : [...selectedIds].filter((id) => id !== entry.id))} />
                    </td>
                    <td>{name ? name(entry.item) : <strong>{entry.name}</strong>}<small>{entry.caption}</small></td>
                    <td><span className={severityClassName(entry.severity)}>{entry.severity}</span></td>
                    <td>
                      <div className="ai-policy-framework-logos">
                        {entry.statuses.map((shown) => <span key={shown} className={catalogStatusClass(shown)}>{formatLabel(shown)}</span>)}
                      </div>
                    </td>
                    <td>{entry.lastChange ? <LastChange change={entry.lastChange} /> : '—'}</td>
                    {columns.map((column) => <td key={column.header}>{column.cell(entry.item)}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {pause.dialog}
    </section>
  );
}
