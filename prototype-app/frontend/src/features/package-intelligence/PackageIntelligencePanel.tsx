import { InfoTooltip } from '../../components/InfoTooltip';
import { packageStateClass } from './presentation';
import { lazy, Suspense, useState, type ReactNode } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { packageIntelligence, type PackageEvidence, type VersionKey } from './api';

const DependencyGraph = lazy(() => import('./PackageDependencyGraph'));

const label = (value: string) => value.replace(/_/g, ' ').toLowerCase();

type ComponentSecurityContext = {
  applicableCount: number; criticalCount: number; highCount: number; findingCount: number; isEol: boolean;
  onReview: (section: 'vulnerabilities' | 'findings' | 'lifecycle') => void;
};

/** One evidence presentation for declared BOM software and observed infrastructure software. */
export function PackageIntelligencePanel({ subjectId, kind = 'components', expanded = false, securityContext, overviewDetails, additionalDetails, onSelectComponent }: { onSelectComponent?: (coordinate: string) => void; overviewDetails?: ReactNode; additionalDetails?: ReactNode; securityContext?: ComponentSecurityContext; subjectId: string; kind?: 'components' | 'software'; expanded?: boolean }) {
  const actor = useActor();
  const cache = useQueryClient();
  const [open, setOpen] = useState(false);
  const visible = expanded || open;
  const key = ['package-intelligence', actor?.tenantId, kind, subjectId];
  const evidence = useQuery({ queryKey: key, queryFn: () => packageIntelligence.read(kind, subjectId),
    enabled: visible && !!actor?.tenantId,
    refetchInterval: query => visible && query.state.data?.some(row => row.state === 'PENDING') ? 10000 : false,
  });
  const refresh = useMutation({ mutationFn: () => packageIntelligence.refresh(kind, subjectId),
    onSuccess: () => cache.invalidateQueries({ queryKey: key }),
  });
  const canRefresh = ['SECURITY_ANALYST', 'INVENTORY_ADMIN', 'TENANT_ADMIN', 'CREATOR', 'OPERATOR'].some(role => hasRole(actor, role));
  const Container = expanded ? 'section' : 'details';
  return <Container className={expanded ? "component-security-overview" : "panel package-intelligence-panel"} open={expanded ? undefined : open} onToggle={expanded ? undefined : event => {
    if (event.target === event.currentTarget) setOpen(event.currentTarget.open);
  }}>
    {!expanded && <summary>Package intelligence</summary>}
    {visible ? <div>
      {!evidence.data?.length && <p className="panel-caption">Package enrichment: <span className="status-pill status-unknown">Pending</span></p>}
      {evidence.data?.map(row => <p key={`status-${row.componentId}`} className="panel-caption">Package enrichment: <span className={packageStateClass(row.snapshotId ? 'ENRICHED' : row.reason.toLowerCase().includes('not permitted') ? 'UNSUPPORTED' : 'PENDING')} title={row.reason}>{row.snapshotId ? 'Enriched' : row.reason.toLowerCase().includes('not permitted') ? 'Excluded by policy' : 'Pending'}</span></p>)}
      {evidence.data?.map(row => <Evidence key={row.componentId} row={row} securityContext={securityContext} overviewDetails={overviewDetails} additionalDetails={additionalDetails} onSelectComponent={onSelectComponent} />)}
      {overviewDetails && !evidence.data?.length ? <Evidence row={{ componentId: subjectId, purl: null, state: 'PENDING', reason: 'Package evidence is unavailable or loading', snapshotId: null, checkedAt: null, evidence: {} }} securityContext={securityContext} overviewDetails={overviewDetails} additionalDetails={additionalDetails} onSelectComponent={onSelectComponent} /> : null}
      {kind === 'software' && <div className="component-evidence-controls">
      <p className="panel-caption">Public package evidence supplements imported or observed context. Missing coverage is unknown. Package metadata alone does not change security scores; published applicable advisories use the existing security policy.</p>
      <button className="btn btn-secondary" type="button" disabled={!canRefresh || refresh.isPending}
        onClick={() => refresh.mutate()}>{refresh.isPending ? 'Requesting refresh…' : 'Refresh package evidence'}</button>
      {refresh.isSuccess ? <p role="status">Refresh request processed. Pending evidence will update here; provider retrieval is separate from vulnerability evaluation.</p> : null}
      {refresh.isError ? <p role="alert">Could not request package evidence: {refresh.error.message}</p> : null}
      {evidence.isPending ? <p role="status">Loading package coverage…</p> : null}
      {evidence.isError ? <p role="alert">Package evidence is unavailable. <button type="button" className="btn-link" onClick={() => void evidence.refetch()}>Retry</button></p> : null}
      {kind === 'software' ? <p className="panel-caption">Showing up to 50 distinct package variants. Installed Assets retains the full installation inventory.</p> : null}
      {evidence.data?.length === 0 ? <p>No active software package mappings are available for this identity.</p> : null}
      </div>}
      {kind === 'components' && evidence.isError && <p role="alert">Package evidence is unavailable. <button type="button" className="btn-link" onClick={() => void evidence.refetch()}>Retry</button></p>}
    </div> : null}
  </Container>;
}

export function Evidence({ row, securityContext, overviewDetails, additionalDetails, onSelectComponent }: { onSelectComponent?: (coordinate: string) => void; row: PackageEvidence; securityContext?: ComponentSecurityContext; overviewDetails?: ReactNode; additionalDetails?: ReactNode }) {
  const data = row.evidence;
  const version = data.version;
  const checks = data.project?.scorecard;
  const attention: { title: string; description: ReactNode; action?: () => void }[] = [];
  if (securityContext?.applicableCount) attention.push({ title: 'Review applicable vulnerabilities', description: `${securityContext.applicableCount} applicable vulnerabilities · ${securityContext.criticalCount} critical · ${securityContext.highCount} high.`, action: () => securityContext.onReview('vulnerabilities') });
  if (securityContext?.findingCount) attention.push({ title: 'Review open findings', description: `${securityContext.findingCount} open findings tied to this component.`, action: () => securityContext.onReview('findings') });
  if (securityContext?.isEol) attention.push({ title: 'Replace the EOL version', description: 'This component version is end-of-life. Review supported releases.', action: () => securityContext.onReview('lifecycle') });
  if (version?.isDeprecated) attention.push({ title: 'Replace the deprecated package', description: version.deprecatedReason || 'The provider reports this package version as deprecated.' });
  if (version?.advisoryKeys?.length) attention.push({ title: 'Review upstream advisories', description: `${version.advisoryKeys.length} upstream advisory references. These are separate from confirmed applicable vulnerabilities.` });
  const weakChecks = checks?.checks?.filter(check => check.score >= 0 && check.score <= 3) ?? [];
  if (weakChecks.length) attention.push({ title: 'Repository security gaps', description: <RepositoryChecks checks={weakChecks} repository={data.project?.projectKey?.id} date={checks?.date} /> });
  if (data.warnings?.length || !version?.attestations?.some(item => item.verified)) attention.push({ title: 'Review supply chain evidence gaps', description: data.warnings?.length ? data.warnings.map(label).join(', ') : 'Build provenance verification is not established; this does not mean verification failed.' });
  const dependencyWidget = (
      <section className="panel package-security-card component-dependency-widget" aria-label="Dependency graph">
        <h4>Dependency graph</h4>
        <p className="panel-caption">{data.graphContext || 'Upstream dependencies are separate from your imported BOM and do not establish deployed components.'}</p>
        {data.upstreamGraph?.nodes?.length || data.dependencyComparison ? <Suspense fallback={<p role="status">Loading dependency graph…</p>}><DependencyGraph upstream={data.upstreamGraph ?? {}} importedDirect={data.dependencyComparison?.importedDirect ?? []} root={row.purl ?? row.componentId} onSelectComponent={onSelectComponent} /></Suspense> : <p>Dependency graph is unavailable for this package snapshot.</p>}
      </section>
  );
  return <section className="package-evidence" aria-label={`Package evidence ${row.purl ?? row.componentId}`}>
    <>
      <div className={overviewDetails ? "bom-security-overview-grid" : "package-security-grid"}>
        {overviewDetails && <div className="bom-security-details">{overviewDetails}{dependencyWidget}</div>}
        <div className="bom-security-actions">
        <section className="panel package-security-card" aria-label="Needs Attention">
          <h4>Needs Attention</h4>
          <div className="cvd2-wf-cards">
            {attention.map((item, index) => {
              const content = <><div className="cvd2-wf-card-num">{index + 1}</div><div className="cvd2-wf-card-body"><div className="cvd2-wf-card-title-row"><span className="cvd2-wf-card-title">{item.title}</span></div><div className="cvd2-wf-card-sub">{item.description}</div></div></>;
              return item.action ? <button type="button" className="cvd2-wf-card" key={item.title} onClick={item.action}>{content}</button> : <div className="cvd2-wf-card" key={item.title}>{content}</div>;
            })}
          </div>
          {!attention.length ? <p>No attention signals were returned in this evidence snapshot. This does not establish safety.</p> : null}
          <SecurityRow label="Advisory references"><AdvisoryLinks items={version?.advisoryKeys} /></SecurityRow>
        </section>
        <section className="panel package-security-card" aria-label="Remediation recommendation">
          <h4>Remediation recommendation</h4>
          <p>{securityContext?.isEol || version?.isDeprecated
            ? 'Move to a supported, non-deprecated release.'
            : securityContext?.applicableCount
              ? `Address ${securityContext.applicableCount} applicable vulnerabilities; confirm fixed versions in the advisories.`
              : 'Confirm advisory applicability before planning a security upgrade.'}</p>
          <SecurityRow label="Upgrade candidates">{data.upgradeCandidates?.length ? <span className="package-advisory-links">{data.upgradeCandidates.map((candidate, index) => <CandidateLink key={index} versionKey={candidate.versionKey} />)}</span> : 'No candidate available.'}</SecurityRow>
          <p className="panel-caption">Validate advisory fixes and compatibility; candidates are not confirmed fixes.</p>
          <p>After upgrading, regenerate the SBOM and rerun tests and vulnerability assessment.</p>
        </section>
        </div>
      </div>
      {data.warnings?.length ? <p role="status">Evidence gaps: {data.warnings.map(label).join(', ')}</p> : null}
      {!overviewDetails && dependencyWidget}
      <details className="panel package-security-card"><summary>Additional details</summary>
        <div className="cvd2-wf-cards component-additional-details">
          <AdditionalItem number={1} title="Repository & assessment">
            <SecurityRow label="Repository">{repositoryUrl(data.project?.projectKey?.id) ? <a className="btn-link" href={repositoryUrl(data.project?.projectKey?.id)!} target="_blank" rel="noopener noreferrer">{data.project?.projectKey?.id}</a> : 'Not provided'}</SecurityRow>
            <SecurityRow label="Overall practices">{checks?.overallScore == null || checks.overallScore < 0 ? 'Not assessed' : `${checks.overallScore}/10`}</SecurityRow>
            <SecurityRow label="Assessment date">{checks?.date ? formatEvidenceDate(checks.date) : 'Not provided by deps.dev'}</SecurityRow>
            {!checks && <p className="panel-caption">No repository scorecard was returned by deps.dev.</p>}
            {data.projectMapping?.relationProvenance && <SecurityRow label="Repository mapping">{label(data.projectMapping.relationProvenance)}</SecurityRow>}
            {!weakChecks.length && checks?.checks?.length ? <RepositoryChecks checks={checks.checks} repository={data.project?.projectKey?.id} /> : null}
          </AdditionalItem>
          <AdditionalItem number={2} title="Build provenance">
            {version?.attestations?.length ? version.attestations.map((item, index) => <div key={index}>
              <SecurityRow label="Attestation">{item.type} · {item.verified ? 'Provider-verified' : 'Verification not established'}</SecurityRow>
              {item.sourceRepository && <SecurityRow label="Build source">{item.sourceRepository}</SecurityRow>}
              {item.commit && <SecurityRow label="Commit"><span className="mono">{item.commit}</span></SecurityRow>}
            </div>) : <p>No attestation details available.</p>}
          </AdditionalItem>
          {(data.requirementRows?.length || data.dependencyComparison) ? <AdditionalItem number={3} title="Dependency declarations">
            {data.dependencyComparison && <>
              <SecurityRow label="Comparison coverage">{data.dependencyComparison.identityComparisonComplete ? 'Complete for returned identities' : 'Partial'}</SecurityRow>
              <SecurityRow label="Upstream-only packages">{data.dependencyComparison.upstreamOnly.length}</SecurityRow>
            </>}
            {data.requirementRows?.length ? <div className="component-additional-table table-scroll"><table className="data-table"><thead><tr><th>Package</th><th>Declared requirement</th><th>Scope</th></tr></thead><tbody>{data.requirementRows.map((item, index) => <tr key={index}><td>{item.name}</td><td>{item.requirement}</td><td>{item.scope}</td></tr>)}</tbody></table></div> : null}
          </AdditionalItem> : null}
          {data.candidateEvidence && <AdditionalItem number={4} title="Candidate release evidence">
            <SecurityRow label="License declarations">{data.candidateEvidence.licenses?.join(', ') || 'Not provided'}</SecurityRow>
            <SecurityRow label="Deprecated">{data.candidateEvidence.isDeprecated ? 'Yes' : 'Not reported'}</SecurityRow>
            <SecurityRow label="Candidate advisories"><AdvisoryLinks items={data.candidateEvidence.advisoryKeys} /></SecurityRow>
          </AdditionalItem>}
          {additionalDetails && <AdditionalItem number={5} title="Release history">{additionalDetails}</AdditionalItem>}
          <AdditionalItem number={6} title="Evidence record">
            <SecurityRow label="Provider">{data.provider || 'Not provided'}</SecurityRow>
            <SecurityRow label="Retrieved">{row.checkedAt ? formatEvidenceDate(row.checkedAt) : 'Not retrieved'}</SecurityRow>

            <SecurityRow label="Metadata assessed">{row.snapshotId && row.assessedSnapshotId === row.snapshotId ? row.assessedAt ? formatEvidenceDate(row.assessedAt) : 'Current snapshot' : 'Pending or unavailable'}</SecurityRow>
            {row.snapshotId && <SecurityRow label="Snapshot"><span className="mono">{row.snapshotId}</span></SecurityRow>}
            {version?.versionKey && <a className="btn-link" target="_blank" rel="noopener noreferrer" href={`https://api.deps.dev/v3/systems/${encodeURIComponent(version.versionKey.system)}/packages/${encodeURIComponent(version.versionKey.name)}/versions/${encodeURIComponent(version.versionKey.version)}`}>View source response ↗</a>}
          </AdditionalItem>
        </div>
      </details>
    </>
  </section>;
}

function AdditionalItem({ number, title, children }: { number: number; title: string; children: ReactNode }) {
  return <div className="cvd2-wf-card component-additional-item"><div className="cvd2-wf-card-num" aria-hidden="true">{number}</div><div className="cvd2-wf-card-body"><h5 className="cvd2-wf-card-title">{title}</h5>{children}</div></div>;
}
function formatEvidenceDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Not provided' : date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
function repositoryUrl(value?: string): string | null {
  if (!value) return null;
  return safeWebUrl(/^(github|gitlab)\.com\//.test(value) ? `https://${value}` : value);
}

const CHECK_DESCRIPTIONS: Record<string, string> = {
  'Dangerous-Workflow': 'Safer GitHub Actions workflows',
  'Security-Policy': 'Clear instructions for reporting security issues',
  'CII-Best-Practices': 'OpenSSF Best Practices badge',
  'Token-Permissions': 'Limited workflow token permissions',
  'Fuzzing': 'Automated testing with unexpected inputs',
  'Code-Review': 'Changes reviewed before merging',
  'Maintained': 'Recent maintenance activity',
  'Branch-Protection': 'Protected release branches',
  'Dependency-Update-Tool': 'Automated dependency updates',
  'Pinned-Dependencies': 'Build dependencies pinned to specific versions',
  'SAST': 'Automated source-code security analysis',
  'Vulnerabilities': 'Known vulnerabilities in repository dependencies',
  'Signed-Releases': 'Cryptographically signed releases',
};

export function RepositoryChecks({ checks, repository, date }: { checks: { name: string; score: number; reason?: string }[]; repository?: string; date?: string }) {
  const repo = repository?.replace(/^https?:\/\//, '').replace(/\/$/, '');
  const report = repo && /^(github|gitlab)\.com\/[^/]+\/[^/?#]+$/.test(repo) ? `https://scorecard.dev/viewer/?uri=${encodeURIComponent(repo)}` : null;
  return <div className="repository-checks">
    <span className="status-pill status-unknown">Repository practices · not component CVEs</span>
    <ul>{checks.map(check => {
      const description = CHECK_DESCRIPTIONS[check.name] || `Repository practice: ${check.name.replace(/-/g, ' ')}`;
      const score = check.score < 0 ? 'Not assessed' : `${check.score}/10`;
      const explanation = `${check.name}: ${score}. ${check.score < 0 ? 'No reliable assessment is available; this is not a failing score.' : 'Higher is better. 0 is the lowest score, 10 the highest. Scoutgrid highlights scores 0–3 for review.'} ${check.reason ? `Provider explanation: ${check.reason}. ` : ''}This is an upstream repository heuristic, not confirmation that this component version is vulnerable.`;
      return <li key={check.name}><span>{description}</span><span className="repository-check-score">{score} <span tabIndex={0} aria-label={explanation}><InfoTooltip text={explanation} /></span></span></li>;
    })}</ul>
    <p className="panel-caption">These checks describe upstream development practices, not confirmed vulnerabilities in this component.{date ? ` Assessed ${date}.` : ''}</p>
    {report ? <a className="btn-link" href={report} target="_blank" rel="noopener noreferrer">Open Scorecard report ↗</a> : <span className="panel-caption">Scorecard report link unavailable: repository identity is missing or unsupported.</span>}
    {report && <p className="panel-caption">The source report may contain a newer assessment.</p>}
  </div>;
}

export function CandidateLink({ versionKey }: { versionKey?: VersionKey }) {
  if (!versionKey?.system || !versionKey.name || !versionKey.version) return <span>Candidate identity unavailable</span>;
  const url = `https://deps.dev/${encodeURIComponent(versionKey.system.toLowerCase())}/${encodeURIComponent(versionKey.name)}/${encodeURIComponent(versionKey.version)}`;
  return <a className="btn-link" href={url} target="_blank" rel="noopener noreferrer" aria-label={`Investigate ${versionKey.name}@${versionKey.version}`}>{versionKey.name}@{versionKey.version}</a>;
}

function safeWebUrl(value?: string): string | null {
  if (!value) return null;
  try { const url = new URL(value); return ['https:', 'http:'].includes(url.protocol) ? url.href : null; } catch { return null; }
}

export function AdvisoryLinks({ items }: { items?: { id: string }[] }) {
  if (!items?.length) return <>None returned; this is not proof of safety</>;
  return <span className="package-advisory-links">{items.map(item => {
    const id = item.id;
    const url = /^GHSA-[a-z0-9-]+$/i.test(id) ? `https://github.com/advisories/${encodeURIComponent(id)}`
      : /^CVE-\d{4}-\d+$/i.test(id) ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`
      : `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
    return <a key={id} className="btn-link" href={url} target="_blank" rel="noopener noreferrer">{id}</a>;
  })}</span>;
}

function SecurityRow({ label, children }: { label: string; children: React.ReactNode }) {
  return <div className="package-security-row"><span>{label}</span><span>{children}</span></div>;
}
