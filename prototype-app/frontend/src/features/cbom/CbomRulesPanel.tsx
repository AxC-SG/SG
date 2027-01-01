import { useQuery } from '@tanstack/react-query';
import React from 'react';
import { api, type CbomRuleConfiguration } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { ActiveFilterChips, ResultScope, type ActiveFilter } from '../../components/QueueControls';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { formatLabel } from '../cve-workbench/formatting';
import { PolicyInsightCard, PolicyToolbar } from '../policies/PolicyControls';
import { severitiesOf } from '../policies/severity';
import { CbomRuleRows } from './CbomRuleRows';
import { CbomThresholdsPanel } from './CbomThresholdsPanel';
import { formatDate, formatDay } from './labels';
import { useRuleSwitch } from './useRuleSwitch';

/** Tenant CBOM rules: which ones run, what they mean, their thresholds, and the package's releases and changes. */
export function CbomRulesPanel() {
  const isTenantAdmin = hasRole(useActor(), 'TENANT_ADMIN');
  const query = useQuery({ queryKey: ['cbom-rule-configuration'], queryFn: () => api.getCbomRuleConfiguration() });
  const requiresBackendUpgrade = query.isSuccess && !Array.isArray(query.data?.disabledRuleIds);
  const config = requiresBackendUpgrade ? undefined : query.data;

  if (!config) {
    return (
      <section className="panel" aria-label="CBOM rules">
        <AsyncSection state={query.isPending ? 'pending' : 'error'} loadingLabel="Loading rules…"
          errorMessage={requiresBackendUpgrade
            ? 'The running backend needs an upgrade before CBOM policy settings can be viewed or changed. Your saved settings have not been changed.'
            : 'The CBOM rules could not be loaded.'}
          onRetry={() => void query.refetch()} retrying={query.isFetching} retryLabel="Retry rules" />
      </section>
    );
  }
  return (
    <>
      <RuleInsights config={config} />
      <RuleList config={config} isTenantAdmin={isTenantAdmin} />
      <CbomThresholdsPanel config={config} isTenantAdmin={isTenantAdmin} />
      <RuleRecords config={config} />
    </>
  );
}

function RuleInsights({ config }: { config: CbomRuleConfiguration }) {
  const { rules } = config;
  const off = rules.filter((rule) => config.disabledRuleIds.includes(rule.id)).length;
  const withSeverity = (severity: string) => rules.filter((rule) => rule.severity?.toUpperCase() === severity).length;
  const critical = withSeverity('CRITICAL');
  const high = withSeverity('HIGH');
  const openFindings = rules.reduce((sum, rule) => sum + rule.openFindings, 0);
  const firing = rules.filter((rule) => rule.openFindings > 0).length;
  const paused = rules.filter((rule) => rule.paused).length;
  const release = config.versions.find((version) => version.version === config.effectiveVersion);
  const frameworks = new Map<string, { title: string; flagged: number }>();
  rules.forEach((rule) => rule.frameworks?.forEach((framework) => {
    const entry = frameworks.get(framework.frameworkId) ?? { title: framework.title, flagged: 0 };
    if (framework.result === 'NOT_ACCEPTED') entry.flagged += 1;
    frameworks.set(framework.frameworkId, entry);
  }));
  return (
    <>
      <section className="ai-policy-insight-grid" aria-label="Rule insights">
        <PolicyInsightCard tone="accent" label="Rule package" value={rules.length.toLocaleString()} detail={`rules in ${config.packageId}`} />
        <PolicyInsightCard tone="accent" label="Rules on" value={(rules.length - off).toLocaleString()} detail={`${off} turned off`} />
        <PolicyInsightCard tone={critical > 0 ? 'critical' : 'accent'} label="High-priority rules" value={(critical + high).toLocaleString()} detail={`${critical} critical · ${high} high`} />
        <PolicyInsightCard tone={openFindings > 0 ? 'warn' : 'positive'} label="Open findings" value={openFindings.toLocaleString()} detail={`from ${firing} ${firing === 1 ? 'rule' : 'rules'}`} />
        <PolicyInsightCard tone={paused > 0 ? 'warn' : 'positive'} label="Paused by the platform" value={paused.toLocaleString()} detail={paused === 1 ? 'rule not running' : 'rules not running'} />
        <PolicyInsightCard tone="accent" label="Version in use" value={config.effectiveVersion} detail={release ? `released ${formatDay(release.releasedAt)}` : 'the same for every workspace'} />
      </section>
      {frameworks.size > 0 ? (
        <section className="ai-policy-insight-grid" aria-label="Rules for each framework">
          {Array.from(frameworks, ([id, { title, flagged }]) => (
            <PolicyInsightCard key={id} tone="accent" label={title} value={flagged.toLocaleString()} detail={`${flagged === 1 ? 'rule finds' : 'rules find'} what it does not accept`} />
          ))}
        </section>
      ) : null}
    </>
  );
}

function RuleList({ config, isTenantAdmin }: { config: CbomRuleConfiguration; isTenantAdmin: boolean }) {
  const [severity, setSeverity] = React.useState<string | null>(null);
  const [search, setSearch] = React.useState('');
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(new Set());
  const ruleSwitch = useRuleSwitch(config, () => setSelectedIds(new Set()));

  const isOff = (id: string) => config.disabledRuleIds.includes(id);
  const term = search.trim().toLowerCase();
  const visible = config.rules.filter((rule) => (!severity || rule.severity?.toUpperCase() === severity)
    && `${rule.title ?? ''} ${rule.id} ${formatLabel(rule.category ?? '')}`.toLowerCase().includes(term));
  const clearFilters = () => { setSeverity(null); setSearch(''); };
  const filters: ActiveFilter[] = [
    ...(severity ? [{ key: 'severity', label: 'Severity', value: formatLabel(severity), onRemove: () => setSeverity(null) }] : []),
    ...(term ? [{ key: 'search', label: 'Search', value: search.trim(), onRemove: () => setSearch('') }] : []),
  ];

  // Only rules in sight are changed, so a filter never hides what an action reaches.
  const selected = visible.filter((rule) => selectedIds.has(rule.id));
  const toTurnOff = selected.filter((rule) => !isOff(rule.id));
  const toTurnOn = selected.filter((rule) => isOff(rule.id));
  const allSelected = visible.length > 0 && selected.length === visible.length;
  const select = (ids: string[], checked: boolean) => setSelectedIds((current) => {
    const next = new Set(current);
    ids.forEach((id) => { if (checked) next.add(id); else next.delete(id); });
    return next;
  });
  const disabled = !isTenantAdmin || ruleSwitch.isPending;

  return (
    <>
      <PolicyToolbar severities={severitiesOf(config.rules.map((rule) => rule.severity))} severity={severity} onSeverity={setSeverity}
        search={search} onSearch={setSearch} searchLabel="Search rules">
        {isTenantAdmin ? (
          <>
            <button type="button" className="btn btn-secondary ai-policy-execute-button" disabled={disabled || toTurnOn.length === 0} onClick={() => ruleSwitch.request(toTurnOn, true)}>
              Turn on{toTurnOn.length > 0 ? ` ${toTurnOn.length}` : ''}
            </button>
            <button type="button" className="btn btn-secondary ai-policy-execute-button" disabled={disabled || toTurnOff.length === 0} onClick={() => ruleSwitch.request(toTurnOff, false)}>
              Turn off{toTurnOff.length > 0 ? ` ${toTurnOff.length}` : ''}
            </button>
          </>
        ) : null}
      </PolicyToolbar>
      {ruleSwitch.notice}
      <ActiveFilterChips filters={filters} onClearAll={clearFilters} label="Active rule filters" />
      <ResultScope offset={0} count={visible.length} total={config.rules.length} noun="rule" filtered={filters.length > 0} />
      {selected.length > 0 ? <div className="ai-policy-selection-status">{selected.length} {selected.length === 1 ? 'rule' : 'rules'} selected.</div> : null}
      <div className="panel ai-security-table-panel">
        {visible.length === 0 ? (
          <AsyncSection state="filtered-empty" filteredEmptyMessage="No rules match the current filters." onClearFilters={clearFilters} />
        ) : (
          <div className="table-scroll" role="region" aria-label="CBOM rules" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>
                    <input className="ai-policy-select-checkbox" type="checkbox" aria-label="Select all visible rules" checked={allSelected} disabled={disabled}
                      ref={(element) => { if (element) element.indeterminate = selected.length > 0 && !allSelected; }}
                      onChange={(event) => select(visible.map((rule) => rule.id), event.target.checked)} />
                  </th>
                  <th>Rule</th><th>Severity</th><th>Framework</th><th>Open findings</th><th>Category</th><th>On/off</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((rule) => (
                  <CbomRuleRows key={rule.id} rule={rule} on={!isOff(rule.id)} disabled={disabled} selected={selectedIds.has(rule.id)}
                    onSelected={(checked) => select([rule.id], checked)} onSwitch={(enabled) => ruleSwitch.request([rule], enabled)} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {ruleSwitch.dialog}
    </>
  );
}

function RuleRecords({ config }: { config: CbomRuleConfiguration }) {
  return (
    <div className="policy-records">
      <section className="panel" aria-labelledby="cbom-rule-releases">
        <div className="panel-header"><h3 id="cbom-rule-releases">Release notes</h3></div>
        <p className="panel-caption">The newest version runs for every workspace. CBOMs are checked again when a new version is released.</p>
        <ul className="policy-record-list">
          {config.versions.map((version) => (
            <li key={version.version}>
              <strong>{version.version}</strong>{version.version === config.effectiveVersion ? ' (in use)' : ''} · {formatDay(version.releasedAt)}
              <div className="panel-caption">{version.releaseNotes}</div>
            </li>
          ))}
        </ul>
      </section>
      <section className="panel" aria-labelledby="cbom-rule-history">
        <div className="panel-header"><h3 id="cbom-rule-history">Change history</h3></div>
        {config.history.length === 0 ? <p className="panel-caption">No changes yet.</p> : (
          <ul className="policy-record-list">
            {config.history.map((entry) => (
              <li key={entry.id}>
                <strong>{entry.action === 'ROLLOUT_UPGRADE' ? `Updated to ${entry.toVersion ?? 'a new version'}` : 'Configuration changed'}</strong>
                {' '}by {entry.actor} · {formatDate(entry.createdAt)}
                <div className="panel-caption">{entry.reason}</div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
