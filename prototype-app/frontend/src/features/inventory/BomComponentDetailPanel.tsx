import React from 'react';
import { ComponentAdditionalDetails } from './ComponentAdditionalDetails';
import { ComponentSecuritySummary } from './ComponentSecuritySummary';
import { UnifiedComponentDependencies } from './UnifiedComponentDependencies';
import { allBomComponents, componentIdentity } from './componentIdentity';
import { BomEvaluationPanel } from './BomEvaluationPanel';
import { lifecycleExplanation, lifecycleTooltip, lifecycleValue, lifecycleVersions } from './lifecycle';
import { LifecyclePill } from './LifecyclePill';
import { Link } from 'react-router-dom';
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type ApplicationRiskSummary, type BomComponentDetail, type BomComponentSummaryItem } from '../../api/client';
import type { Finding } from '../findings/types';
import { timeAgo } from '../../lib/time';
import { pathForVulnRepoView, pathForFindingDetail } from '../../app/routes';
import { AsyncSection } from '../../components/AsyncSection';
import { Dialog } from '../../components/Dialog';

// ── Shared pills / badges ────────────────────────────────────────────────────

function SeverityPill({ severity }: { severity: string | null }) {
  const map: Record<string, string> = {
    CRITICAL: 'status-pill status-failure',
    HIGH:     'status-pill status-warning',
    MEDIUM:   'status-pill status-unknown',
    LOW:      'status-pill status-open',
  };
  return <span className={map[severity ?? ''] ?? 'status-pill'}>{severity ?? '—'}</span>;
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

function BomTypeTag({ type }: { type: string }) {
  const colors: Record<string, string> = {
    SBOM: '#2563eb', AI_BOM: '#0891b2', CBOM: '#7c3aed', VENDOR: '#059669',
  };
  const label = type === 'AI_BOM' ? 'AI BOM' : type;
  const color = colors[type] ?? 'var(--dp-text-2)';
  return (
    <span style={{
      display: 'inline-flex', padding: '2px 7px', borderRadius: 999,
      fontSize: 10, fontWeight: 700, letterSpacing: '0.05em',
      color, background: `color-mix(in srgb, ${color} 12%, transparent)`,
      border: `1px solid ${color}40`,
    }}>
      {label}
    </span>
  );
}

function ApplicabilityPill({ state }: { state: string }) {
  const map: Record<string, string> = {
    APPLICABLE:     'status-pill inv-status-applicable',
    NOT_APPLICABLE: 'status-pill status-suppressed',
    UNKNOWN:        'status-pill status-unknown',
  };
  const label: Record<string, string> = {
    APPLICABLE: 'APPLICABLE', NOT_APPLICABLE: 'NOT APPLICABLE', UNKNOWN: 'UNKNOWN', NO_MATCH: 'No match', NOT_EVALUATED: 'Not evaluated',
  };
  return <span className={map[state] ?? 'status-pill'}>{label[state] ?? state}</span>;
}

function StatusPill({ status }: { status: string }) {
  const map: Record<string, string> = {
    OPEN:        'status-pill status-open',
    RESOLVED:    'status-pill status-suppressed',
    SUPPRESSED:  'status-pill status-suppressed',
    AUTO_CLOSED: 'status-pill status-auto_closed',
  };
  return <span className={map[status] ?? 'status-pill'}>{status.replace('_', ' ')}</span>;
}

// ── Tab bar ──────────────────────────────────────────────────────────────────

type Tab = 'overview' | 'applications' | 'vulnerabilities' | 'findings';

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

// ── Detail row helper ────────────────────────────────────────────────────────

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

// ── Stat card helper ─────────────────────────────────────────────────────────

function StatCard({ label, value, color }: { label: string; value: React.ReactNode; color?: string }) {
  return (
    <div className="panel" style={{ padding: '12px 16px', textAlign: 'center', minWidth: 90 }}>
      <div style={{ fontSize: 22, fontWeight: 700, color: color ?? 'var(--dp-text)' }}>{value}</div>
      <div className="panel-caption" style={{ fontSize: 10 }}>{label}</div>
    </div>
  );
}

// ── Overview tab ─────────────────────────────────────────────────────────────

function OverviewTab({ details, members, versions }: { details: BomComponentDetail[]; members: BomComponentSummaryItem[]; versions: string[] }) {
  const first = details[0];
  return <section className="panel" style={{ padding: 16 }} aria-label="Component details" id="bom-component-details">
    <h4 style={{ margin: '0 0 12px' }}>Details</h4>
    <DetailRow label="Name">{first.packageName}</DetailRow>
    {first.packageGroup && <DetailRow label="Group">{first.packageGroup}</DetailRow>}
    <DetailRow label="Versions">{versions.join(', ') || 'Unversioned'}</DetailRow>
    <DetailRow label="Lifecycle"><ul className="lifecycle-versions">{lifecycleVersions(members).map(item => <li key={item.componentId}>
      <strong>{item.version ?? 'Unversioned'}</strong> <LifecyclePill value={lifecycleValue(item)} />
      <div className="panel-caption">{lifecycleExplanation(item)}</div>
    </li>)}</ul></DetailRow>
    <DetailRow label="Ecosystem">{first.ecosystem ?? '—'}</DetailRow>
    <DetailRow label="Applications">{new Set(details.map(item => item.assetId)).size}</DetailRow>
    <DetailRow label="BOM types"><div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>{[...new Set(details.flatMap(item => item.bomTypes))].map(type => <BomTypeTag key={type} type={type} />)}</div></DetailRow>
    <DetailRow label="Last observed">{timeAgo(details.map(item => item.lastObservedAt).sort().slice(-1)[0] ?? first.lastObservedAt)}</DetailRow>
  </section>;
}

// ── Applications tab ─────────────────────────────────────────────────────────

function ApplicationsTab({ details, members, onSelectApp }: { details: BomComponentDetail[]; members: BomComponentSummaryItem[]; onSelectApp?: (app: ApplicationRiskSummary) => void }) {
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [showCreateModal, setShowCreateModal] = React.useState(false);
  const [message, setMessage] = React.useState('');
  const apps = useQuery({ queryKey: ['application-risk'], queryFn: () => api.getApplicationRisk(), staleTime: 60_000 });
  const selectedDetails = details.filter(item => selected.has(item.componentId));
  const selectedAppCount = new Set(selectedDetails.map(item => item.assetId)).size;
  return <>
    {message && <p role="status">{message}</p>}
    {apps.isError && <AsyncSection state="error" errorMessage="Failed to load application details." onRetry={() => void apps.refetch()} retryLabel="Retry applications" />}
    {selectedDetails.length > 0 && <div className="panel" style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
      <span>{selectedDetails.length} application/version records selected</span>
      <button type="button" className="btn btn-primary btn-sm" onClick={() => setShowCreateModal(true)}>Create Findings for {selectedAppCount} app{selectedAppCount === 1 ? '' : 's'}</button>
      <button type="button" className="btn btn-secondary btn-sm" onClick={() => setSelected(new Set())}>Clear</button>
    </div>}
    <div className="table-scroll"><table className="data-table"><thead><tr>
      <th><input type="checkbox" aria-label="Select all application versions" checked={details.length > 0 && details.every(item => selected.has(item.componentId))} onChange={event => setSelected(event.target.checked ? new Set(details.map(item => item.componentId)) : new Set())} /></th>
      <th>Application</th><th>Version</th><th>BOM types</th><th>Applicable CVEs</th><th>Lifecycle</th>
    </tr></thead><tbody>{details.map(item => {
      const app = apps.data?.find(app => app.assetId === item.assetId);
      const member = members.find(member => member.componentId === item.componentId);
      return <tr key={item.componentId}>
        <td><input type="checkbox" aria-label={details.length === 1 ? `Select ${item.assetName}` : `Select ${item.assetName} ${item.version ?? 'unversioned'}`} checked={selected.has(item.componentId)} onChange={event => setSelected(previous => { const next = new Set(previous); if (event.target.checked) next.add(item.componentId); else next.delete(item.componentId); return next; })} /></td>
        <td>{app && onSelectApp ? <button type="button" className="btn-link" onClick={() => onSelectApp(app)}>{item.assetName}</button> : item.assetName}</td>
        <td>{item.version ?? '—'}</td><td>{item.bomTypes.map(type => <BomTypeTag key={type} type={type} />)}</td>
        <td>{new Set(item.cves.filter(cve => cve.applicabilityState === 'APPLICABLE').map(cve => cve.externalId)).size}</td>
        <td>{member && <LifecyclePill value={lifecycleValue(member)} title={lifecycleTooltip([member])} />}</td>
      </tr>;
    })}</tbody></table></div>
    {showCreateModal && <FindingConfigModal details={selectedDetails} onClose={() => setShowCreateModal(false)} onCreated={result => { setMessage(result ?? ''); setShowCreateModal(false); }} />}
  </>;
}

// ── Vulnerabilities tab ───────────────────────────────────────────────────────

function VulnerabilitiesTab({ details }: { details: BomComponentDetail[] }) {
  const severityOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const sorted = details.flatMap(d => d.cves.map(cve => ({ ...cve, component: d }))).sort((a, b) =>
    (severityOrder[a.severity ?? ''] ?? 9) - (severityOrder[b.severity ?? ''] ?? 9)
  );

  if (sorted.length === 0) {
    return <div className="empty-state"><p>No correlated CVEs for this component.</p></div>;
  }

  return (
    <div className="table-scroll">
      <table className="data-table">
        <thead>
          <tr>
            <th>CVE ID</th><th>Version</th><th>Application</th>
            <th>Severity</th>
            <th>CVSS</th>
            <th>EPSS</th>
            <th>Applicability</th>
            <th>Title</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map(cve => (
            <tr key={`${cve.component.componentId}:${cve.cveId}`}>
              <td className="mono" style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
                <Link to={pathForVulnRepoView('org-cves', cve.externalId)}>{cve.externalId}</Link>
              </td>
              <td>{cve.component.version ?? '—'}</td><td>{cve.component.assetName}</td>
              <td><SeverityPill severity={cve.severity} /></td>
              <td>{cve.cvssScore != null ? cve.cvssScore.toFixed(1) : '—'}</td>
              <td>{cve.epssScore != null ? `${(cve.epssScore * 100).toFixed(2)}%` : '—'}</td>
              <td><ApplicabilityPill state={cve.applicabilityState} /></td>
              <td style={{ maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {cve.title ?? '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function EvaluationRun({ componentId }: { componentId: string }) {
  const [selected, setSelected] = React.useState(0);
  const start = useMutation({ mutationFn: () => api.startBomEvaluationScope({ scope: 'COMPONENT', targetId: componentId, mode: 'ALL' }) });
  const jobs = start.data ?? [];
  const chosen = jobs[selected] ?? jobs[0];
  return <>
    <p>Evaluate only this component in its associated active BOMs. Existing analyst decisions and source documents are retained.</p>
    <button disabled={start.isPending} onClick={() => start.mutate()}>Evaluate selected component</button>
    {start.isError && <p role="alert">{start.error instanceof Error ? start.error.message : 'Component evaluation could not be queued.'}</p>}
    {start.isSuccess && jobs.length === 0 && <p>No active BOM scope was found for this component. Its source mapping needs review.</p>}
    {jobs.length > 1 && <label>Associated BOM evaluation <select value={selected} onChange={event => setSelected(Number(event.target.value))}>{jobs.map((j,index) => <option key={j.id} value={index}>{j.bomId}</option>)}</select></label>}
    {chosen && <BomEvaluationPanel key={chosen.bomId} bomId={chosen.bomId} componentId={componentId} />}
  </>;
}

function ComponentEvaluation({ details, initialComponentId, initialVersion }: { details: BomComponentDetail[]; initialComponentId: string; initialVersion?: string }) {
  const fieldId = React.useId();
  const initial = details.find(item => item.componentId === initialComponentId && (!initialVersion || item.version === initialVersion)) ?? details.find(item => initialVersion && item.version === initialVersion) ?? details[0];
  const [selected, setSelected] = React.useState(initial.componentId);
  const target = details.find(item => item.componentId === selected) ?? initial;
  return <details className="panel" style={{ padding: 16 }} aria-label="Component evaluation">
    <summary>Evaluate this component</summary>
    <div className="unified-component-toolbar" style={{ marginTop: 12 }}><label htmlFor={`${fieldId}-version`}>Evaluation version</label>
      <select id={`${fieldId}-version`} className="filter-input" aria-label="Evaluation version" value={target.componentId} onChange={event => setSelected(event.target.value)}>
        {details.map(item => <option key={item.componentId} value={item.componentId}>{item.version ?? 'Unversioned'} · {item.assetName}</option>)}
      </select>
    </div>
    <p className="panel-caption">Evaluation and matching evidence: {target.version ?? 'Unversioned'} · {target.assetName}</p>
    <EvaluationRun key={`evaluation:${target.componentId}`} componentId={target.componentId} />
    <CorrelationEvidence key={`correlation:${target.componentId}`} componentId={target.componentId} />
  </details>;
}

function CorrelationEvidence({ componentId }: { componentId: string }) {
  const [expanded, setExpanded] = React.useState(false);
  const evidence = useQuery({ queryKey: ['bom-correlation', componentId], queryFn: () => api.getBomCorrelationExplanations(componentId), enabled: expanded });
  return <details onToggle={event => setExpanded(event.currentTarget.open)} className="panel" style={{padding:16}}>
    <summary>Why did this component match?</summary>
    <p>Document links, confirmed applicability, and unknown outcomes have different meanings. No result does not establish that this component is safe.</p>
    {expanded && evidence.isPending && <p role="status">Loading correlation evidence…</p>}
    {evidence.isError && <p role="alert">Correlation evidence could not be loaded.</p>}
    {evidence.data?.length === 0 && <p>No correlation decisions are recorded. Evaluation or additional identity/version evidence may be needed.</p>}
    {evidence.data?.map((e, index) => <div key={`${e.advisory}-${index}`}><h4>{e.advisory} · {e.state}</h4><p>{e.detail ?? e.reason ?? 'No explanation supplied'}</p><p>Match: {e.matchedBy ?? 'Unknown'} · Source: {e.source ?? 'Unknown'}{e.confidence != null ? ` · Confidence: ${e.confidence}` : ''}{e.evaluatedAt ? ` · Evaluated: ${new Date(e.evaluatedAt).toLocaleString()}` : ''}</p></div>)}
  </details>;
}

// ── Findings tab ─────────────────────────────────────────────────────────────

function FindingsTab({ details }: { details: BomComponentDetail[] }) {
  const queries = useQueries({ queries: details.map(d => ({ queryKey: ['findings', 'component', d.componentId], queryFn: () => api.getBomComponentFindings(d.componentId) })) });
  const isPending = queries.some(query => query.isPending);
  const isError = queries.some(query => query.isError);
  const findingsQuery = { refetch: () => Promise.all(queries.map(query => query.refetch())), isFetching: queries.some(query => query.isFetching) };
  const data = [...new Map(queries.flatMap(query => query.data ?? []).map(finding => [finding.id, finding])).values()];
  const d = details[0];
  if (isPending) {
    return (
      <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
        <div className="loading-spinner" />
        <p className="panel-caption" style={{ marginTop: 12 }}>Loading findings…</p>
      </div>
    );
  }
  if (isError) {
    return (
      <div className="panel" style={{ padding: 32 }}>
        <AsyncSection
          state="error"
          errorMessage="Failed to load findings."
          onRetry={() => void findingsQuery.refetch()}
          retryLabel="Retry findings"
          retrying={findingsQuery.isFetching}
        />
      </div>
    );
  }

  const findings: Finding[] = data ?? [];

  if (findings.length === 0) {
    return (
      <div className="empty-state">
        <p>No open findings for <strong>{d.packageName}</strong>.</p>
      </div>
    );
  }

  const severityOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const sorted = [...findings].sort((a, b) =>
    (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9)
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div className="panel-caption" style={{ fontSize: 11 }}>
        {findings.length} open finding{findings.length !== 1 ? 's' : ''} for {d.packageName}
        {d.ecosystem ? ` (${d.ecosystem})` : ''}
      </div>
      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Severity</th>
              <th>CVE</th>
              <th>Asset</th><th>Version</th>
              <th>Status</th>
              <th>CVSS / EPSS</th>
              <th>First seen</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map(f => (
              <tr key={f.id} style={{ cursor: 'pointer' }}>
                <td className="mono" style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
                  <Link
                    to={pathForFindingDetail(f.displayId || f.id)}
                    state={{ finding: f }}
                    style={{ color: 'var(--dp-accent)', textDecoration: 'underline' }}
                    onClick={e => e.stopPropagation()}
                  >
                    {f.displayId}
                  </Link>
                </td>
                <td><SeverityPill severity={f.severity} /></td>
                <td className="mono" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                  {f.exposures?.length ? [...new Set(f.exposures.filter(e => e.state === 'AFFECTED').map(e => e.externalId))].join(', ') : f.vulnerabilityId ?? '—'}
                </td>
                <td style={{ maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {f.assetName}
                </td>
                <td>{f.exposures?.length ? [...new Set(f.exposures.filter(e => e.state === 'AFFECTED').map(e => e.version))].join(', ') : f.packageVersion ?? details.find(item => item.componentId === f.componentId)?.version ?? '—'}</td><td><StatusPill status={f.status} /></td>
                <td>
                  <span style={{ fontSize: 11 }}>
                    {f.riskScore != null ? f.riskScore.toFixed(1) : '—'}
                    {f.epss != null && (
                      <span className="panel-caption" style={{ marginLeft: 4 }}>
                        {(f.epss * 100).toFixed(1)}%
                      </span>
                    )}
                  </span>
                </td>
                <td className="panel-caption" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                  {timeAgo(f.firstObservedAt)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// ── Finding Configuration Modal ───────────────────────────────────────────────

function FindingConfigModal({ details, onClose, onCreated }: {
  details: BomComponentDetail[];
  onClose: () => void;
  onCreated: (msg?: string) => void;
}) {
  const d = details[0];
  const [title, setTitle] = React.useState(`${d.packageName} remediation`);
  const [priority, setPriority] = React.useState('MEDIUM');
  const [dueDate, setDueDate] = React.useState('');
  const [tags, setTags] = React.useState('');
  const [notes, setNotes] = React.useState('');
  const applicationIds = [...new Set(details.map(item => item.assetId))].sort();
  const componentIds = [...new Set(details.map(item => item.componentId))].sort();
  const scope = { componentId: d.componentId, applicationIds, componentIds };
  const preview = useQuery({ queryKey: ['component-finding-preview', d.componentId, applicationIds, componentIds], queryFn: () => api.previewComponentFindings(scope) });
  const queryClient = useQueryClient();
  const fieldId = React.useId();
  const mutation = useMutation({
    mutationFn: () => api.createComponentFindings({ ...scope, title: title.trim(), priority,
      dueAt: dueDate ? new Date(`${dueDate}T23:59:59`).toISOString() : undefined,
      tags: tags.split(',').map(tag => tag.trim()).filter(Boolean), notes: notes.trim() }),
    onSuccess: result => {
      void queryClient.invalidateQueries({ queryKey: ['findings'] });
      void queryClient.invalidateQueries({ queryKey: ['component-finding-preview'] });
      onCreated(`${result.createdCount} created, ${result.updatedCount} updated, ${result.reopenedCount} reopened.${result.skippedApplications.length ? ` ${result.skippedApplications.length} application(s) skipped: no applicable CVEs.` : ''}`);
      onClose();
    },
  });

  return (
    <Dialog
      isOpen
      labelledBy={`${fieldId}-title`}
      onClose={onClose}
      busy={mutation.isPending}
      busyMessage="Creating findings… this panel can be closed when the request finishes."
      className="panel cve-findings-config-panel"
    >
        {/* Header */}
        <div className="cve-findings-modal-header">
          <div>
            <h3 id={`${fieldId}-title`} style={{ margin: '0 0 4px', fontSize: 17, fontWeight: 700 }}>Create Findings</h3>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--dp-text-2)' }}>
              Configure scope and metadata for <strong>{d.packageName}</strong>.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            disabled={mutation.isPending}
            style={{
              background: 'color-mix(in srgb, var(--dp-critical) 10%, transparent)',
              border: 'none',
              borderRadius: 8,
              width: 32,
              height: 32,
              cursor: 'pointer',
              fontSize: 16,
              color: 'var(--dp-critical)',
              flexShrink: 0,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >✕</button>
        </div>

        {/* Scrollable body */}
        <div className="cve-findings-modal-grid">
          {mutation.isError && (
            <div className="notice error" role="alert" style={{ marginBottom: 12 }}>
              {mutation.error instanceof Error ? mutation.error.message : 'Failed to create findings.'}
            </div>
          )}

          <p className="panel-caption">One finding per application for this component, combining only the checked versions and their applicable CVEs.</p>
          {preview.isPending && <p role="status">Checking application scope…</p>}
          {preview.isError && <div role="alert">Unable to load finding scope. <button type="button" className="btn btn-secondary" onClick={() => void preview.refetch()}>Retry scope</button></div>}
          {preview.data && <div className="table-scroll"><table className="data-table"><thead><tr><th>Application</th><th>Affected versions</th><th>CVEs</th><th>Action</th></tr></thead><tbody>
            {preview.data.applications.map(app => <tr key={app.applicationId}><td>{app.applicationName}</td><td>{app.affectedVersions.join(', ') || '—'}</td><td><details><summary>{app.cves.length}</summary>{app.cves.join(', ') || 'None'}</details></td><td>{app.skippedReason ? `Skipped — ${app.skippedReason}` : app.existingFindingId ? 'Update finding' : 'Create finding'}</td></tr>)}
          </tbody></table></div>}

          {/* Finding title — full width */}
          <div className="cw-field">
            <label className="cw-label" htmlFor={`${fieldId}-name`}>Finding title</label>
            <input id={`${fieldId}-name`} className="cw-input" value={title} onChange={e => setTitle(e.target.value)} />
          </div>

          {/* Priority + Due date — 2-col */}
          <div className="cve-findings-modal-row">
            <div className="cw-field">
              <label className="cw-label" htmlFor={`${fieldId}-priority`}>Priority</label>
              <select id={`${fieldId}-priority`} className="cw-input" value={priority} onChange={e => setPriority(e.target.value)}>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>
            <div className="cw-field">
              <label className="cw-label" htmlFor={`${fieldId}-due`}>Due date</label>
              <input id={`${fieldId}-due`} type="date" className="cw-input" value={dueDate} onChange={e => setDueDate(e.target.value)} />
            </div>
          </div>

          {/* Tags — full width */}
          <div className="cw-field">
            <label className="cw-label" htmlFor={`${fieldId}-tags`}>Tags</label>
            <input id={`${fieldId}-tags`} className="cw-input" placeholder="e.g. internet-facing, patching" value={tags} onChange={e => setTags(e.target.value)} />
          </div>

          {/* Notes */}
          <div className="cw-field">
            <label className="cw-label" htmlFor={`${fieldId}-notes`}>Notes</label>
            <textarea
              id={`${fieldId}-notes`}
              className="cw-input cw-textarea"
              placeholder="Describe remediation approach or ticket creation context…"
              value={notes}
              onChange={e => setNotes(e.target.value)}
              style={{ minHeight: 96 }}
            />
          </div>
        </div>

        {/* Footer */}
        <div className="cve-findings-modal-actions" style={{ padding: '14px 20px', flexShrink: 0 }}>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={mutation.isPending}>
            Close
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={mutation.isPending || !title.trim() || !preview.data?.findingCount || preview.isFetching}
            onClick={() => mutation.mutate()}
          >
            {mutation.isPending ? 'Saving…' : `Create / update findings (${preview.data?.findingCount ?? 0})`}
          </button>
        </div>
    </Dialog>
  );
}

// ── Header summary stats ──────────────────────────────────────────────────────

export function BomComponentDetailPanel({ componentId, seed, initialVersion, onClose, backLabel = '← Back to BOM Components', onSelectApp }: {
  componentId: string;
  seed: BomComponentSummaryItem;
  initialVersion?: string;
  onClose: () => void;
  backLabel?: string;
  onSelectApp?: (app: ApplicationRiskSummary) => void;
}) {
  const filterId = React.useId();
  const [versionFilter, setVersionFilter] = React.useState('');
  const [activeTab, setActiveTab] = React.useState<Tab>('overview');
  const [dependency, setDependency] = React.useState<BomComponentSummaryItem | null>(null);
  const [dependencyMessage, setDependencyMessage] = React.useState('');
  const inventory = useQuery({ queryKey: ['bom-components'], queryFn: () => allBomComponents(), staleTime: 60_000 });
  const family = (inventory.data ?? []).filter(item => componentIdentity(item) === componentIdentity(seed));
  const versions = [...new Set(family.map(item => item.version).filter((value): value is string => value !== null))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const scoped = family.filter(item => !versionFilter || item.version === versionFilter);
  const detailQueries = useQueries({ queries: scoped.map(item => ({ queryKey: ['bom-component-detail', item.componentId], queryFn: () => api.getBomComponentDetail(item.componentId) })) });
  const findingQueries = useQueries({ queries: scoped.map(item => ({ queryKey: ['findings', 'component', item.componentId], queryFn: () => api.getBomComponentFindings(item.componentId) })) });
  const details = detailQueries.flatMap(query => query.data ? [query.data] : []);
  const pending = inventory.isPending || detailQueries.some(query => query.isPending);
  const error = inventory.isError || detailQueries.some(query => query.isError);
  const findings = [...new Map(findingQueries.flatMap(query => query.data ?? []).map(finding => [finding.id, finding])).values()];
  const findingCountReady = findingQueries.every(query => query.isSuccess);
  const cves = [...new Map(details.flatMap(item => item.cves.filter(cve => cve.applicabilityState === 'APPLICABLE')).map(cve => [cve.externalId, cve])).values()];
  const allAdvisoryCount = new Set(details.flatMap(item => item.cves.map(cve => cve.externalId))).size;
  const riskOrder = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const risk = scoped.reduce((level, item) => riskOrder.indexOf(item.riskLevel) > riskOrder.indexOf(level) ? item.riskLevel : level, 'NONE');
  const tabs: { key: Tab; label: string }[] = [
    { key: 'overview', label: 'Overview' },
    { key: 'applications', label: `Applications (${new Set(scoped.map(item => item.assetId)).size})` },
    { key: 'vulnerabilities', label: `Vulnerabilities (${allAdvisoryCount})` },
    { key: 'findings', label: `Findings${findingCountReady ? ` (${findings.length})` : ''}` },
  ];
  const openDependency = (targetComponentId?: string) => {
    setDependencyMessage('');
    const match = targetComponentId ? inventory.data?.find(item => item.componentId === targetComponentId) : undefined;
    if (match) setDependency(match);
    else setDependencyMessage('This dependency has no component record in its source application.');
  };
  return <>
  <div className="unified-component-page" style={{ display: dependency ? 'none' : 'flex', flexDirection: 'column', gap: 16 }}>
    <div><button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>{backLabel}</button></div>
    <section className="panel" aria-label="Package summary" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 16 }}>
      <div><h2 style={{ margin: '0 0 8px' }}>{seed.packageName}</h2><p className="mono panel-caption">{componentIdentity(seed)}</p><RiskPill level={risk} />
        <div style={{ display: 'flex', gap: 4, marginTop: 8 }}>{[...new Set(scoped.flatMap(item => item.bomTypes))].map(type => <BomTypeTag key={type} type={type} />)}</div>
      </div>
      {!pending && !error && <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
        <StatCard label="Total CVEs" value={cves.length} />
        <StatCard label="Critical" value={cves.filter(cve => cve.severity === 'CRITICAL').length} />
        <StatCard label="High" value={cves.filter(cve => cve.severity === 'HIGH').length} />
        <StatCard label="EOL versions" value={new Set(details.filter(item => item.isEol).map(item => item.version)).size} />
      </div>}
    </section>
    <div className="unified-component-toolbar"><label htmlFor={`${filterId}-version`}>Version filter</label>
      <select id={`${filterId}-version`} className="filter-input" aria-label="Version filter" value={versionFilter} onChange={event => { setVersionFilter(event.target.value); setDependencyMessage(''); }}>
        <option value="">All versions</option>{versions.map(version => <option key={version} value={version}>{version}</option>)}
      </select>
    </div>
    {(pending || error) && <AsyncSection state={pending ? 'pending' : 'error'} loadingLabel="Loading component versions…" errorMessage="Failed to load component details." onRetry={() => { if (inventory.isError) void inventory.refetch(); detailQueries.filter(query => query.isError).forEach(query => void query.refetch()); }} retryLabel="Retry component details" />}
    {!pending && !error && !scoped.length && <p role="status">No active component records for this selection.</p>}
    {!pending && !error && details.length > 0 && <>
      <TabBar active={activeTab} tabs={tabs} onSelect={setActiveTab} />
      {findingQueries.some(query => query.isError) && <p role="alert">Some findings could not be loaded. <button type="button" className="btn-link" onClick={() => findingQueries.filter(query => query.isError).forEach(query => void query.refetch())}>Retry findings</button></p>}
      {activeTab === 'overview' && <>
        <div className="bom-security-overview-grid">
          <div className="bom-security-details"><OverviewTab details={details} members={scoped} versions={versions} />
            <UnifiedComponentDependencies members={scoped} inventory={inventory.data ?? []} onSelectComponent={(_coordinate, targetId) => openDependency(targetId)} />
            {dependencyMessage && <p role="status">{dependencyMessage}</p>}
          </div>
          <div className="bom-security-actions"><ComponentSecuritySummary details={details} findingsByComponent={new Map(scoped.map((item, index) => [item.componentId, findingQueries[index].data]))} onReview={section => { setActiveTab(section === 'lifecycle' ? 'overview' : section); if (section === 'lifecycle') document.getElementById('bom-component-details')?.scrollIntoView?.({ behavior: 'smooth' }); }} /></div>
        </div>
        <ComponentAdditionalDetails details={details} />
        <ComponentEvaluation key={versionFilter} details={details} initialComponentId={componentId} initialVersion={initialVersion} />
      </>}
      {activeTab === 'applications' && <ApplicationsTab key={versionFilter} details={details} members={scoped} onSelectApp={onSelectApp} />}
      {activeTab === 'vulnerabilities' && <VulnerabilitiesTab details={details} />}
      {activeTab === 'findings' && <FindingsTab details={details} />}
    </>}
  </div>
  {dependency && <BomComponentDetailPanel key={componentIdentity(dependency)} componentId={dependency.componentId} seed={dependency} initialVersion={dependency.version ?? undefined} onClose={() => setDependency(null)} backLabel="← Back to previous component" onSelectApp={onSelectApp} />}
  </>;
}
