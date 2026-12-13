import { packageStateClass } from './presentation';
import { lazy, Suspense, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { timeAgo } from '../../lib/time';
import { packageIntelligence, type PackageEvidence, type PackagePolicy } from './api';

const DependencyGraph = lazy(() => import('./PackageDependencyGraph'));

const label = (value: string) => value.replace(/_/g, ' ').toLowerCase();

/** One evidence presentation for declared BOM software and observed infrastructure software. */
export function PackageIntelligencePanel({ subjectId, kind = 'components' }: { subjectId: string; kind?: 'components' | 'software' }) {
  const actor = useActor();
  const cache = useQueryClient();
  const [open, setOpen] = useState(false);
  const key = ['package-intelligence', actor?.tenantId, kind, subjectId];
  const evidence = useQuery({ queryKey: key, queryFn: () => packageIntelligence.read(kind, subjectId),
    enabled: open && !!actor?.tenantId,
    refetchInterval: query => open && query.state.data?.some(row => row.state === 'PENDING') ? 10000 : false,
  });
  const refresh = useMutation({ mutationFn: () => packageIntelligence.refresh(kind, subjectId),
    onSuccess: () => cache.invalidateQueries({ queryKey: key }),
  });
  const canRefresh = ['SECURITY_ANALYST', 'INVENTORY_ADMIN', 'TENANT_ADMIN', 'CREATOR', 'OPERATOR'].some(role => hasRole(actor, role));
  return <details className="panel package-intelligence-panel" open={open} onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Package intelligence</summary>
    {open ? <div>
      <p className="panel-caption">Public package evidence supplements imported or observed context. Missing coverage is unknown. Package metadata alone does not change security scores; published applicable advisories use the existing security policy.</p>
      <button className="btn btn-secondary" type="button" disabled={!canRefresh || refresh.isPending}
        onClick={() => refresh.mutate()}>{refresh.isPending ? 'Requesting refresh…' : 'Refresh package evidence'}</button>
      {refresh.isSuccess ? <p role="status">Refresh request processed. Pending evidence will update here; provider retrieval is separate from vulnerability evaluation.</p> : null}
      {refresh.isError ? <p role="alert">Could not request package evidence: {refresh.error.message}</p> : null}
      {evidence.isPending ? <p role="status">Loading package coverage…</p> : null}
      {evidence.isError ? <p role="alert">Package evidence is unavailable. <button type="button" className="btn-link" onClick={() => void evidence.refetch()}>Retry</button></p> : null}
      {kind === 'software' ? <p className="panel-caption">Showing up to 50 distinct package variants. Installed Assets retains the full installation inventory.</p> : null}
      {evidence.data?.length === 0 ? <p>No active software package mappings are available for this identity.</p> : null}
      {evidence.data?.map(row => <Evidence key={row.componentId} row={row} />)}
      {(hasRole(actor, 'TENANT_ADMIN') || hasRole(actor, 'CREATOR')) ? <LookupPolicy /> : null}
    </div> : null}
  </details>;
}

export function Evidence({ row }: { row: PackageEvidence }) {
  const [showGraph, setShowGraph] = useState(false);
  const [requirementsOpen, setRequirementsOpen] = useState(false);
  const data = row.evidence;
  const version = data.version;
  const checks = data.project?.scorecard;
  return <section className="package-evidence" aria-label={`Package evidence ${row.purl ?? row.componentId}`}>
    <p><strong className="mono">{row.purl ?? 'Package identity unavailable'}</strong>{' '}
      <span className={packageStateClass(row.state)}>{label(row.state)}</span></p>
    <p className="panel-caption">{row.reason}{row.checkedAt ? ` · retrieved ${timeAgo(row.checkedAt)}` : ''}</p>
    {row.snapshotId ? <>
      <p className="panel-caption">{row.assessedSnapshotId === row.snapshotId ? `Metadata assessment uses this snapshot${row.assessedAt ? ` · assessed ${timeAgo(row.assessedAt)}` : ''}.` : 'Published metadata awaits a matching metadata assessment; vulnerability evaluation has its own publication inputs.'}</p>
      <dl>
        <dt>External license declarations</dt><dd>{version?.licenses?.join(', ') || 'Unknown'}</dd>
        <dt>Deprecation</dt><dd>{version?.isDeprecated ? version.deprecatedReason || 'Deprecated' : 'No deprecation reported; support status is separate'}</dd>
        <dt>Advisory references</dt><dd>{version?.advisoryKeys?.map(a => a.id).join(', ') || 'None returned; this is not proof of safety'}</dd>
        <dt>Repository mapping</dt><dd>{data.project?.projectKey?.id ?? 'Unknown'} · {data.projectMapping?.relationProvenance ?? 'Unknown confidence'}</dd>
        <dt>Repository practices</dt><dd>{checks?.overallScore == null || checks.overallScore < 0 ? 'Unknown' : `${checks.overallScore}/10 (higher is better), ${checks.date ?? 'date unavailable'}`}</dd>
        <dt>Evidence source</dt><dd>{data.provider ?? 'Unknown'} · snapshot <span className="mono">{row.snapshotId}</span>{version?.versionKey ? <> · <a className="btn-link" target="_blank" rel="noopener noreferrer" href={`https://api.deps.dev/v3/systems/${encodeURIComponent(version.versionKey.system)}/packages/${encodeURIComponent(version.versionKey.name)}/versions/${encodeURIComponent(version.versionKey.version)}`}>View source response</a></> : null}</dd>
      </dl>
      {checks?.checks?.length ? <details><summary>Repository checks</summary><ul>{checks.checks.map(check => <li key={check.name}>{check.name}: {check.score < 0 ? 'Unavailable' : `${check.score}/10`} — {check.reason}</li>)}</ul></details> : null}
      <details><summary>Provenance evidence</summary>{version?.attestations?.length ? <ul>{version.attestations.map((item, index) => <li key={`${item.type}-${index}`}>
        {item.type} · {item.verified ? 'Verification reported by deps.dev' : 'Verification not established'} · {item.sourceRepository ?? 'Repository unknown'} {item.commit ?? ''}
      </li>)}</ul> : <p>No attestations returned. This is an evidence gap, not a failed verification.</p>}</details>
      <details><summary>Upstream dependencies</summary><p>{data.graphContext ?? 'Upstream dependency coverage is unavailable or not requested.'}</p>
        <p>These entries are not added to imported components or observed installations.</p>
        {data.dependencyComparison ? <section aria-label="Direct dependency comparison"><p>{data.dependencyComparison.scope}</p>
          <p>{data.dependencyComparison.importedDirect.length} imported direct coordinates · {data.dependencyComparison.upstreamDirect.length} upstream direct coordinates · identity comparison {data.dependencyComparison.identityComparisonComplete ? 'complete for the returned entries' : 'partial'}</p>
          <details><summary>Imported direct dependencies</summary><ul>{data.dependencyComparison.importedDirect.map(value => <li key={value}>{value}</li>)}</ul></details>
          <details><summary>Upstream-only investigation candidates</summary><ul>{data.dependencyComparison.upstreamOnly.map(value => <li key={value}>{value}</li>)}</ul></details>
        </section> : null}
        {data.upstreamGraph?.nodes?.length ? <><button className="btn btn-secondary" type="button" aria-expanded={showGraph} onClick={() => setShowGraph(value => !value)}>{showGraph ? 'Hide dependency graph' : 'Explore dependency graph'}</button>
          {showGraph ? <Suspense fallback={<p role="status">Loading dependency graph…</p>}><DependencyGraph upstream={data.upstreamGraph} importedDirect={data.dependencyComparison?.importedDirect ?? []} root={row.purl ?? row.componentId} /></Suspense> : null}</> : null}
        {data.upstreamGraph?.nodes?.length ? <ul>{data.upstreamGraph.nodes.slice(0, 50).map((node, index) => <li key={index}>{node.versionKey?.name}@{node.versionKey?.version}</li>)}</ul> : null}
        {(data.upstreamGraph?.nodes?.length ?? 0) > 50 ? <p>Showing the first 50 upstream entries.</p> : null}
      </details>
      <details open={requirementsOpen} onToggle={event => setRequirementsOpen(event.currentTarget.open)}><summary>Upstream dependency constraints</summary>
        {requirementsOpen ? <><p>Requirements declared upstream are separate from your imported lockfile and do not establish deployed versions or upgrade compatibility.</p>
          {data.requirementRows?.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Package</th><th>Requirement</th><th>Scope</th></tr></thead><tbody>{data.requirementRows.map((item, index) => <tr key={`${item.name}-${index}`}><td>{item.name}</td><td className="mono">{item.requirement}</td><td>{item.scope}</td></tr>)}</tbody></table></div> : <p>No requirement rows are available in this snapshot.</p>}
        </> : null}
      </details>
      <details><summary>Upgrade investigation</summary><p>Upstream default-version candidates require advisory, dependency and compatibility validation.</p>
        {data.candidateEvidence ? <dl><dt>Candidate direct advisory references</dt><dd>{data.candidateEvidence.advisoryKeys?.map(item => item.id).join(', ') || 'None returned; this does not establish safety'}</dd>
          <dt>Candidate external licenses</dt><dd>{data.candidateEvidence.licenses?.join(', ') || 'Unknown'}</dd><dt>Candidate deprecation</dt><dd>{data.candidateEvidence.isDeprecated ? 'Reported' : 'Not reported'}</dd></dl> : null}
        {data.upgradeCandidates?.length ? <ul>{data.upgradeCandidates.map((candidate, index) => <li key={index}>{candidate.versionKey?.name}@{candidate.versionKey?.version}</li>)}</ul> : <p>No candidate evidence available.</p>}
      </details>
      {data.warnings?.length ? <p role="status">Evidence gaps: {data.warnings.map(label).join(', ')}</p> : null}
    </> : null}
  </section>;
}

function LookupPolicy() {
  const actor = useActor();
  const query = useQuery({ queryKey: ['package-lookup-policy', actor?.tenantId], queryFn: packageIntelligence.policy });
  const [draft, setDraft] = useState<PackagePolicy | null>(null);
  const cache = useQueryClient();
  const policy = draft ?? query.data;
  const save = useMutation({ mutationFn: () => packageIntelligence.savePolicy(policy!), onSuccess: result => {
    setDraft(result);void cache.invalidateQueries({ queryKey: ['package-intelligence', actor?.tenantId] });
    void cache.invalidateQueries({ queryKey: ['package-lookup-policy', actor?.tenantId] });
  } });
  return <details><summary>External lookup policy</summary>
    <p>Allow only verified public packages. Private packages and internal forks must remain excluded. One exact package prefix per line, ending in @.</p>
    {query.isError ? <p role="alert">Could not load lookup policy.</p> : null}
    {policy ? <>
      <label><input type="checkbox" checked={policy.enabled} onChange={event => setDraft({ ...policy, enabled: event.target.checked })} /> Allow external package lookup</label>
      <label>Allowed public package prefixes<textarea className="filter-input" value={policy.publicPurlPrefixes.join('\n')} placeholder="pkg:npm/react@" onChange={event => setDraft({ ...policy, publicPurlPrefixes: event.target.value.split('\n').filter(Boolean) })} /></label>
      <button className="btn btn-secondary" type="button" disabled={save.isPending} onClick={() => save.mutate()}>Save lookup policy</button>
      {save.isError ? <p role="alert">Could not save policy: {save.error.message}</p> : null}
      {save.isSuccess ? <p role="status">Lookup policy saved.</p> : null}
    </> : <p role="status">Loading lookup policy…</p>}
  </details>;
}
