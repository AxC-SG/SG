import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../../api/client';
import { useActor } from '../../auth/context';
import { AsyncSection } from '../../../components/AsyncSection';
import { ConfirmDialog } from '../../../components/ConfirmDialog';
import { pathForFindingDetail } from '../../../app/routes';
import { useTicketingProviderStatusQuery } from '../../connect/queries';
import type { AutomationPolicy, AutomationPolicyRecord, AutomationTrigger, AutomationScope, AutomationCondition, AutomationTicketTarget } from './types';

const blank = (): AutomationPolicy => ({ name: '', enabled: true, ticketTarget: null, mode: 'INVESTIGATE_THEN_CREATE', applicationIds: [], assetIds: [], softwareIdentityIds: [], bomSourceIds: [], packageNames: [], scopes: ['SOFTWARE_ASSETS', 'SBOM_APPLICATIONS'], conditions: [], severities: ['CRITICAL', 'HIGH'], minimumConfidence: 0.9, triggers: ['MANUAL', 'INVENTORY_EVALUATED', 'SBOM_EVALUATED', 'INTELLIGENCE_UPDATED'], scheduleHours: null });
const triggerLabels: Record<AutomationTrigger, string> = { MANUAL: 'Execute Now', SBOM_EVALUATED: 'After SBOM evaluation', INVENTORY_EVALUATED: 'After software inventory evaluation', INTELLIGENCE_UPDATED: 'After intelligence updates', SCHEDULE: 'Scheduled reconciliation' };
const ticketLabels: Record<AutomationTicketTarget, string> = { SERVICENOW: 'ServiceNow', JIRA: 'Jira' };
const ticketTargetOf = (key: string): AutomationTicketTarget | null => key === 'servicenow' ? 'SERVICENOW' : key === 'jira' ? 'JIRA' : null;
const scopeLabels: Record<AutomationScope, string> = { SOFTWARE_ASSETS: 'Software assets', SBOM_APPLICATIONS: 'SBOM applications' };
const conditionLabels: Record<AutomationCondition['field'], string> = { DESCRIPTION: 'Description', SEVERITY: 'Severity', CVSS: 'CVSS Score', EPSS: 'EPSS Score', EXPLOIT_AVAILABLE: 'Exploit Available', KEV: 'In CISA KEV', PATCH_AVAILABLE: 'Patch Available', ATTACK_VECTOR: 'Attack Vector', ATTACK_COMPLEXITY: 'Attack Complexity', CVE_ID: 'CVE ID', SOURCE: 'Source' };
const booleanCondition = (field: AutomationCondition['field']) => ['KEV','EXPLOIT_AVAILABLE','PATCH_AVAILABLE'].includes(field);
const conditionValues = (field: AutomationCondition['field']): string[] | null => booleanCondition(field) ? ['true','false'] : field === 'SEVERITY' ? ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'] : field === 'ATTACK_VECTOR' ? ['NETWORK','ADJACENT','LOCAL','PHYSICAL'] : field === 'ATTACK_COMPLEXITY' ? ['LOW','MEDIUM','HIGH'] : null;
const newCondition = (field: AutomationCondition['field']): AutomationCondition => ({ field, operator: field === 'CVSS' || field === 'EPSS' ? 'GTE' : field === 'DESCRIPTION' ? 'CONTAINS' : 'EQ', value: conditionValues(field)?.[0] ?? (field === 'CVSS' ? '9' : field === 'EPSS' ? '0.5' : '') });
const scopesOf = (p: AutomationPolicy): AutomationScope[] => p.scopes ?? ['SBOM_APPLICATIONS'];
const modeLabel = (p: AutomationPolicy) => p.mode === 'INVESTIGATE_ONLY' ? 'Investigation only' : p.mode === 'CREATE_FINDINGS' ? 'Create findings' : 'Investigate, then create findings';
const scopeSummary = (p: AutomationPolicy) => [scopesOf(p).includes('SOFTWARE_ASSETS') ? p.assetIds?.length ? `${p.assetIds.length} selected assets` : 'All software assets' : null, scopesOf(p).includes('SBOM_APPLICATIONS') ? p.applicationIds.length ? `${p.applicationIds.length} selected applications` : 'All applications' : null, p.bomSourceIds?.length ? `${p.bomSourceIds.length} selected SBOM sources` : null].filter(Boolean).join(' · ');
type SelectionKey = 'softwareIdentityIds' | 'assetIds' | 'applicationIds' | 'bomSourceIds';
function ScopePicker({ label, values, options, selected, onMode, onChange }: {label: string; values: string[]; options: {id: string; name: string}[]; selected: boolean; onMode: (selected: boolean) => void; onChange: (values: string[]) => void}) {
  const noun = ({'Software scope':'software','Asset scope':'assets','Application scope':'applications','SBOM scope':'SBOM sources'} as Record<string,string>)[label] ?? label;
  return <fieldset className="automation-scope"><legend>{label}</legend><select aria-label={label} value={selected ? 'SELECTED' : 'ALL'} onChange={e => onMode(e.target.value === 'SELECTED')}><option value="ALL">All {noun} in this tenant</option><option value="SELECTED">Selected {noun}</option></select>
    {selected && <div className="automation-choice-list">{!options.length && <p>No active options available in this tenant.</p>}{options.map(option => <label key={option.id}><input type="checkbox" checked={values.includes(option.id)} onChange={() => onChange(values.includes(option.id) ? values.filter(id => id !== option.id) : [...values, option.id])} /> {option.name}</label>)}{!values.length && <p className="field-hint">Select at least one item.</p>}</div>}
  </fieldset>;
}

const message = (error: unknown) => error instanceof Error ? error.message : 'The operation failed.';

export function FindingAutomationSection({ canEdit }: { canEdit: boolean }) {
  const actor = useActor();
  // Unmount forms, selections and mutation state when the active tenant changes.
  return <TenantAutomation key={actor?.tenantId ?? 'none'} tenantId={actor?.tenantId ?? null} canEdit={canEdit && !!actor?.tenantId} />;
}
function TenantAutomation({ tenantId, canEdit }: { tenantId: string | null; canEdit: boolean }) {
  const queryClient = useQueryClient();
  const key = ['finding-automation', tenantId];
  const policies = useQuery({ queryKey: [...key, 'policies'], queryFn: api.listFindingAutomationPolicies, enabled: !!tenantId });
  const runs = useQuery({ queryKey: [...key, 'runs'], queryFn: api.listFindingAutomationRuns, enabled: !!tenantId, refetchInterval: 5000 });
  const options = useQuery({ queryKey: [...key, 'scope-options'], queryFn: api.getFindingAutomationScopeOptions, enabled: !!tenantId });
  const ticketing = useTicketingProviderStatusQuery();
  const configuredTargets = (ticketing.data?.configuredProviders ?? []).map(ticketTargetOf).filter((t): t is AutomationTicketTarget => t !== null);
  const [form, setForm] = useState<AutomationPolicy | null>(null);
  const [selection, setSelection] = useState<Record<SelectionKey, boolean>>({softwareIdentityIds: false, assetIds: false, applicationIds: false, bomSourceIds: false});
  const [editingId, setEditingId] = useState<string | null>(null);
  const [deletePolicy, setDeletePolicy] = useState<AutomationPolicyRecord | null>(null);
  const [selectedRun, setSelectedRun] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [conditionMenu, setConditionMenu] = useState(false);
  const conditionPicker = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (!conditionMenu) return;
    conditionPicker.current?.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
    const outside = (event: PointerEvent) => { if (!conditionPicker.current?.contains(event.target as Node)) setConditionMenu(false); };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [conditionMenu]);
  const items = useQuery({ queryKey: [...key, 'items', selectedRun], queryFn: () => api.getFindingAutomationItems(selectedRun!), enabled: !!tenantId && !!selectedRun, refetchInterval: 5000 });
  const refresh = () => queryClient.invalidateQueries({ queryKey: key });
  const save = useMutation({ mutationFn: ({id, policy}: {id: string | null; policy: AutomationPolicy}) => api.saveFindingAutomationPolicy(id, policy), onSuccess: () => { setForm(null); setNotice('Policy saved.'); void refresh(); } });
  const execute = useMutation({ mutationFn: (id: string) => api.executeFindingAutomation(id, crypto.randomUUID()), onSuccess: () => { setNotice('Run queued. You can leave this page while it runs.'); void refresh(); } });
  const retry = useMutation({ mutationFn: api.retryFindingAutomationRun, onSuccess: () => { void refresh(); } });
  const retryIncident = useMutation({mutationFn: api.retryFindingAutomationIncident, onSuccess: () => {void refresh();}});
  const remove = useMutation({ mutationFn: api.deleteFindingAutomationPolicy, onSuccess: () => { setDeletePolicy(null); void refresh(); } });
  const preview = useMutation({ mutationFn: api.previewFindingAutomation });
  const update = (value: Partial<AutomationPolicy>) => { setForm(current => current ? {...current, ...value} : current); preview.reset(); };
  const begin = (policy: AutomationPolicy, id: string | null) => {
    setConditionMenu(false); setEditingId(id); setForm(policy); setSelection({softwareIdentityIds: !!policy.softwareIdentityIds?.length, assetIds: !!policy.assetIds?.length, applicationIds: !!policy.applicationIds.length, bomSourceIds: !!policy.bomSourceIds?.length}); preview.reset(); save.reset();
  };
  const selectionMissing = form && (Object.keys(selection) as SelectionKey[]).some(field => selection[field] && !(form[field]?.length));
  const picker = (label: string, field: SelectionKey, choices: {id: string; name: string}[]) => form && <ScopePicker label={label} values={form[field] ?? []} options={choices} selected={selection[field]} onMode={selected => {setSelection(p => ({...p, [field]: selected}));if (!selected) update({[field]: []});}} onChange={values => update({[field]: values})} />;
  const toggleScope = (scope: AutomationScope) => {
    if (!form) return;
    const scopes = scopesOf(form).includes(scope) ? scopesOf(form).filter(s => s !== scope) : [...scopesOf(form), scope];
    const triggers = form.triggers.filter(t => (t !== 'SBOM_EVALUATED' || scopes.includes('SBOM_APPLICATIONS')) && (t !== 'INVENTORY_EVALUATED' || scopes.includes('SOFTWARE_ASSETS')));
    const fields: SelectionKey[] = scope === 'SOFTWARE_ASSETS' ? ['assetIds'] : ['applicationIds', 'bomSourceIds'];
    if (!scopes.includes(scope)) {setSelection(p => ({...p, ...Object.fromEntries(fields.map(field => [field, false]))}));}
    update({scopes, triggers, ...(!scopes.includes(scope) ? Object.fromEntries(fields.map(field => [field, []])) : {})});
  };
  if (!tenantId) return <p className="notice">Select a tenant to manage finding automation.</p>;
  return <div className="page-grid">
    <p className="panel-caption">Policies apply only to this tenant. Software assets retain component/CVE findings; SBOM applications group affected versions and CVEs by component. Analyst exceptions and manually resolved findings are preserved.</p>
    {notice && <p role="status">{notice}</p>}
    {[save.error, execute.error, retry.error, retryIncident.error].filter(Boolean).map((error, i) => <p className="notice error" role="alert" key={i}>{message(error)}</p>)}
    <AsyncSection state={policies.isPending ? 'pending' : policies.isError ? 'error' : 'ready'} loadingLabel="Loading automation policies…" errorMessage="Automation policies could not be loaded." onRetry={() => void policies.refetch()}>
      {!policies.data?.length && <p>No finding automation policies configured.</p>}
      {policies.data?.map(policy => <section className="panel" key={policy.id}>
        <h3>{policy.name} <span className="status-pill">{policy.enabled ? 'Enabled' : 'Disabled'}</span></h3>
        <p>{modeLabel(policy.config)} · Revision {policy.revision}</p>
        <p className="panel-caption">{policy.config.triggers.map(t => triggerLabels[t]).join(' · ')}{policy.config.scheduleHours ? ` · Every ${policy.config.scheduleHours} hours` : ''}</p>
        <p className="panel-caption">{scopesOf(policy.config).map(s => scopeLabels[s]).join(', ')} · {policy.config.severities.join(', ')} · Minimum confidence {Math.round(policy.config.minimumConfidence * 100)}% · {scopeSummary(policy.config)}</p>
        {!!policy.config.conditions?.length && <p className="panel-caption">{policy.config.conditions.map(c => `${conditionLabels[c.field]} ${{EQ:'=',NE:'≠',GTE:'≥',LTE:'≤',CONTAINS:'contains'}[c.operator]} ${c.value}`).join(' · ')}</p>}
        {canEdit && <div className="button-row">
          <button className="btn btn-primary" disabled={!policy.enabled || !policy.config.triggers.includes('MANUAL') || execute.isPending} onClick={() => execute.mutate(policy.id)}>Execute Now</button>
          <button className="btn btn-secondary" disabled={save.isPending} onClick={() => save.mutate({ id: policy.id, policy: { ...policy.config, enabled: !policy.enabled } })}>{policy.enabled ? 'Disable' : 'Enable'}</button>
          <button className="btn btn-secondary" onClick={() => begin(policy.config, policy.id)}>Edit</button>
          <button className="btn btn-secondary" onClick={() => setDeletePolicy(policy)}>Delete</button>
        </div>}
      </section>)}
    </AsyncSection>
    {canEdit && !form && <div><button className="btn btn-secondary" onClick={() => begin(blank(), null)}>+ New Auto Investigation Rule</button></div>}
    {canEdit && form && <form className="panel page-grid automation-rule-form" style={{padding: 24}} onSubmit={event => { event.preventDefault(); if (!selectionMissing && scopesOf(form).length) save.mutate({ id: editingId, policy: form }); }}>
      <h3>{editingId ? 'Edit Auto Investigation Rule' : 'New Auto Investigation Rule'}</h3>
      <div className="automation-rule-columns">
        <div className="page-grid">
          <label className="form-field">Rule name<input className="input" required maxLength={200} value={form.name} onChange={e => update({name: e.target.value})} /></label>
          <fieldset><legend>CVE criteria</legend><p className="panel-caption">All conditions must match. Severity and confidence filters also apply.</p>
            {(form.conditions ?? []).map((condition, index) => <div className="automation-condition" key={index}>
              <select aria-label={`Condition ${index + 1} field`} value={condition.field} onChange={e => {const field = e.target.value as AutomationCondition['field'];update({conditions: (form.conditions ?? []).map((c, i) => i === index ? newCondition(field) : c)});}}>{Object.entries(conditionLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select>
              <select aria-label={`Condition ${index + 1} operator`} value={condition.operator} onChange={e => update({conditions: (form.conditions ?? []).map((c, i) => i === index ? {...c, operator: e.target.value as AutomationCondition['operator']} : c)})}>{(condition.field === 'CVSS' || condition.field === 'EPSS' ? ['EQ','NE','GTE','LTE'] : booleanCondition(condition.field) || condition.field === 'ATTACK_VECTOR' || condition.field === 'ATTACK_COMPLEXITY' ? ['EQ','NE'] : ['EQ','NE','CONTAINS']).map(value => <option key={value} value={value}>{{EQ: 'Equals', NE: 'Not equal', GTE: '≥', LTE: '≤', CONTAINS: 'Contains'}[value]}</option>)}</select>
              {conditionValues(condition.field) ? <select aria-label={`Condition ${index + 1} value`} value={condition.value} onChange={e => update({conditions: (form.conditions ?? []).map((c, i) => i === index ? {...c, value: e.target.value} : c)})}>{conditionValues(condition.field)!.map(value => <option key={value}>{value}</option>)}</select> : <input aria-label={`Condition ${index + 1} value`} required type={condition.field === 'CVSS' || condition.field === 'EPSS' ? 'number' : 'text'} min="0" max={condition.field === 'EPSS' ? '1' : '10'} step="any" value={condition.value} onChange={e => update({conditions: (form.conditions ?? []).map((c, i) => i === index ? {...c, value: e.target.value} : c)})} />}
              <button type="button" className="btn btn-secondary" aria-label={`Remove condition ${index + 1}`} onClick={() => update({conditions: (form.conditions ?? []).filter((_, i) => i !== index)})}>Remove</button>
            </div>)}
            <div className="automation-condition-picker" ref={conditionPicker}>
              <button type="button" className="btn btn-secondary" aria-haspopup="menu" aria-expanded={conditionMenu} disabled={(form.conditions?.length ?? 0) >= 30} onClick={() => setConditionMenu(current => !current)}>+ Add Condition</button>
              {conditionMenu && <div role="menu" aria-label="CVE criteria fields" className="panel automation-condition-menu" onKeyDown={event => {
                if(event.key === 'Escape') {setConditionMenu(false);conditionPicker.current?.querySelector<HTMLButtonElement>('button')?.focus();}
                if(event.key === 'ArrowDown' || event.key === 'ArrowUp') {event.preventDefault();const buttons = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="menuitem"]'));const index = buttons.indexOf(document.activeElement as HTMLButtonElement);buttons[(index + (event.key === 'ArrowDown' ? 1 : -1) + buttons.length) % buttons.length]?.focus();}
              }}>{Object.entries(conditionLabels).map(([field, label]) => <button type="button" role="menuitem" key={field} onClick={() => {update({conditions: [...(form.conditions ?? []), newCondition(field as AutomationCondition['field'])]});setConditionMenu(false);conditionPicker.current?.querySelector<HTMLButtonElement>('button')?.focus();}}>{label}</button>)}</div>}
            </div>
            <p className="panel-caption">Exploit Available uses KEV or an exploit-tagged reference. Patch Available means an advisory target has a recorded fixed version.</p>
          </fieldset>
          <fieldset><legend>Severity</legend><div className="button-row">{['CRITICAL','HIGH','MEDIUM','LOW'].map(value => <label key={value}><input type="checkbox" checked={form.severities.includes(value)} onChange={() => update({severities: form.severities.includes(value) ? form.severities.filter(s => s !== value) : [...form.severities, value]})} /> {value}</label>)}</div></fieldset>
          <label className="form-field">Minimum confidence (0–1)<input type="number" min="0" max="1" step="0.01" required value={form.minimumConfidence} onChange={e => update({minimumConfidence: e.target.valueAsNumber})} /></label>
        </div>
        <div className="page-grid">
          <fieldset><legend>Investigation &amp; findings</legend>
            <label className="automation-choice"><input type="checkbox" checked={form.mode !== 'CREATE_FINDINGS'} onChange={e => update({mode: e.target.checked ? 'INVESTIGATE_THEN_CREATE' : 'CREATE_FINDINGS'})} /> Run investigation</label>
            <label className="automation-choice"><input type="checkbox" checked={form.mode !== 'INVESTIGATE_ONLY'} onChange={e => update({mode: e.target.checked ? 'INVESTIGATE_THEN_CREATE' : 'INVESTIGATE_ONLY', ticketTarget: e.target.checked ? form.ticketTarget : null})} /> Create findings</label>
            <p className="panel-caption">{form.mode === 'INVESTIGATE_ONLY' ? 'Investigate and save results without creating findings.' : form.mode === 'CREATE_FINDINGS' ? 'Create findings from confirmed applicable exposures.' : 'Create findings only after successful investigation and confirmed applicability.'}</p>
            <label className="form-field">Create tickets in<select aria-label="Ticket system" value={form.ticketTarget ?? ''} disabled={form.mode === 'INVESTIGATE_ONLY' || (!configuredTargets.length && !form.ticketTarget)} onChange={e => update({ticketTarget: (e.target.value || null) as AutomationTicketTarget | null})}>
              <option value="">{configuredTargets.length ? 'No tickets' : ''}</option>
              {configuredTargets.map(target => <option key={target} value={target}>{ticketLabels[target]}</option>)}
              {form.ticketTarget && !configuredTargets.includes(form.ticketTarget) && <option value={form.ticketTarget}>{ticketLabels[form.ticketTarget]} (not configured)</option>}
            </select></label>
            <p className="panel-caption">{configuredTargets.length ? 'Create a ticket when a finding is created or reopened, using the chosen system’s connector and routing. Delivery failures can be retried separately.' : 'No ticketing integration is configured. Configure ServiceNow or Jira on the Connect page to create tickets.'}</p>
          </fieldset>
          <fieldset><legend>Inventory scope</legend>{(['SOFTWARE_ASSETS','SBOM_APPLICATIONS'] as AutomationScope[]).map(scope => <label className="automation-choice" key={scope}><input type="checkbox" checked={scopesOf(form).includes(scope)} onChange={() => toggleScope(scope)} /> {scopeLabels[scope]}</label>)}</fieldset>
          {options.isError && <p className="notice error" role="alert">Scope options could not be loaded. <button className="btn-link" type="button" onClick={() => void options.refetch()}>Retry scope options</button></p>}
          {picker('Software scope', 'softwareIdentityIds', options.data?.software.map(s => ({id: s.id, name: `${s.name}${s.vendor ? ` · ${s.vendor}` : ''}`})) ?? [])}
          <label className="form-field">Software names (optional, one per line)<textarea value={form.packageNames.join('\n')} onChange={e => update({packageNames: e.target.value.split('\n')})} /></label>
          {scopesOf(form).includes('SOFTWARE_ASSETS') && picker('Asset scope', 'assetIds', options.data?.assets.map(a => ({id: a.id, name: `${a.name} · ${a.type}`})) ?? [])}
          {scopesOf(form).includes('SBOM_APPLICATIONS') && <>
            {picker('Application scope', 'applicationIds', options.data?.applications ?? [])}
            {picker('SBOM scope', 'bomSourceIds', options.data?.bomSources.filter(b => !form.applicationIds.length || form.applicationIds.includes(b.asset_id)).map(b => ({id: b.id, name: `${b.asset_name} · ${b.source_reference || b.supplier || b.id}`})) ?? [])}
          </>}
          <p className="panel-caption">Software asset findings retain asset/component/CVE identity. SBOM findings combine affected versions and CVEs for each application/component.</p>
        </div>
      </div>
      <fieldset><legend>Triggers &amp; schedule</legend><div className="button-row">{(Object.keys(triggerLabels) as AutomationTrigger[]).filter(t => (t !== 'SBOM_EVALUATED' || scopesOf(form).includes('SBOM_APPLICATIONS')) && (t !== 'INVENTORY_EVALUATED' || scopesOf(form).includes('SOFTWARE_ASSETS'))).map(value => <label key={value}><input type="checkbox" checked={form.triggers.includes(value)} onChange={() => update({triggers: form.triggers.includes(value) ? form.triggers.filter(t => t !== value) : [...form.triggers, value], scheduleHours: value === 'SCHEDULE' && !form.triggers.includes(value) ? 24 : form.scheduleHours})} /> {triggerLabels[value]}</label>)}</div></fieldset>
      {form.triggers.includes('SCHEDULE') && <label className="form-field">Run every (hours)<input type="number" required min="1" max="8760" value={form.scheduleHours ?? 24} onChange={e => update({scheduleHours: e.target.valueAsNumber})} /></label>}
      {preview.error && <p className="notice error" role="alert">{message(preview.error)}</p>}
      {preview.data && <div role="status"><p>{preview.data.length} eligible groups · {preview.data.reduce((sum, group) => sum + group.exposures, 0)} version/CVE exposures. Investigation and analyst decisions may reduce the final count.</p><ul>{preview.data.slice(0, 50).map(group => <li key={`${group.assetId}:${group.packageIdentity}`}>{group.assetName} · {scopeLabels[group.scope]} · {group.packageIdentity}</li>)}</ul></div>}
      <div className="button-row"><button type="button" className="btn btn-secondary" disabled={preview.isPending || !!selectionMissing || !scopesOf(form).length} onClick={() => preview.mutate(form)}>Preview scope</button><button className="btn btn-primary" disabled={save.isPending || !form.severities.length || !form.triggers.length || !!selectionMissing || !scopesOf(form).length}>{editingId ? 'Save Changes' : 'Create Rule'}</button><button className="btn btn-secondary" type="button" onClick={() => setForm(null)}>Cancel</button></div>
    </form>}
    <section className="panel"><h3>Run history</h3><AsyncSection state={runs.isPending ? 'pending' : runs.isError ? 'error' : 'ready'} loadingLabel="Loading run history…" errorMessage="Run history could not be loaded." onRetry={() => void runs.refetch()}>
      {!runs.data?.length ? <p>No automation runs yet.</p> : <div className="table-scroll"><table className="data-table" style={{ minWidth: 1100, tableLayout: 'auto', whiteSpace: 'nowrap' }}><thead><tr><th>Policy</th><th>Trigger</th><th>Status</th><th>Progress</th><th>Created</th><th>Updated</th><th>Reopened</th><th>Unchanged</th><th>Skipped</th><th>Investigated</th></tr></thead><tbody>{runs.data.map(run => <React.Fragment key={run.id}><tr><td><button className="btn-link" aria-expanded={selectedRun === run.id} onClick={() => setSelectedRun(selectedRun === run.id ? null : run.id)}>{run.policy_name} · v{run.policy_revision}</button></td><td>{triggerLabels[run.trigger]}</td><td>{run.status}{canEdit && run.status === 'FAILED' && <button className="btn-link" disabled={retry.isPending} onClick={() => retry.mutate(run.id)}>Retry run</button>}{run.error_code && <span className="panel-caption"> · {run.error_code}</span>}</td><td>{run.processed}/{run.total}</td><td>{run.created}</td><td>{run.updated}</td><td>{run.reopened}</td><td>{run.unchanged}</td><td>{run.skipped}</td><td>{run.investigated}</td></tr>{selectedRun === run.id && <tr><td colSpan={10}><AsyncSection state={items.isPending ? 'pending' : items.isError ? 'error' : 'ready'} loadingLabel="Loading run details…" errorMessage="Run details could not be loaded." onRetry={() => void items.refetch()}><ul>{items.data?.map(item => <li key={item.id}>{item.asset_name} · {scopeLabels[item.inventory_scope]} · {item.package_identity} · {item.action ?? item.reason ?? item.status}{item.incident_status && <span> · ServiceNow: {item.incident_key ?? item.incident_status} {item.incident_error}{canEdit && item.incident_delivery_id && ['FAILED','UNCERTAIN'].includes(item.incident_status) && <button className="btn-link" disabled={retryIncident.isPending} onClick={() => retryIncident.mutate(item.incident_delivery_id!)}>Retry incident delivery</button>}</span>}{item.finding_id && <> · <Link to={pathForFindingDetail(item.finding_id)}>Open finding</Link></>}</li>)}</ul></AsyncSection></td></tr>}</React.Fragment>)}</tbody></table></div>}
    </AsyncSection></section>
    <ConfirmDialog isOpen={!!deletePolicy} title="Delete automation policy?" message={<><p>Delete {deletePolicy?.name}? Pending runs will be cancelled. Run history is retained.</p>{remove.error && <p role="alert">{message(remove.error)}</p>}</>} confirmLabel="Delete policy" busy={remove.isPending} onConfirm={() => deletePolicy && remove.mutate(deletePolicy.id)} onCancel={() => setDeletePolicy(null)} />
  </div>;
}
