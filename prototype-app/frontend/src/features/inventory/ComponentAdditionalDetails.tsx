import { useState, type ReactNode } from 'react';
import type { BomComponentDetail } from '../../api/client';
import { AdvisoryLinks, CandidateLink, RepositoryChecks } from '../package-intelligence/PackageIntelligencePanel';
import { useComponentEvidence } from './useComponentEvidence';

type Item = { key: string; title: string; body: ReactNode; };
const label = (value?: string) => value?.replace(/_/g, ' ').toLowerCase() || 'Not provided';
function date(value?: string | null) {
  if (!value) return 'Not provided';
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
function repositoryUrl(value?: string) {
  if (!value) return null;
  try { const url = new URL(/^(github|gitlab)\.com\//.test(value) ? `https://${value}` : value); return ['https:', 'http:'].includes(url.protocol) ? url.href : null; } catch { return null; }
}
function Row({ label, children }: { label: string; children: ReactNode }) {
  return <div className="package-security-row"><span>{label}</span><span>{children}</span></div>;
}

export function ComponentAdditionalDetails({ details }: { details: BomComponentDetail[] }) {
  const [open, setOpen] = useState(false);
  const records = useComponentEvidence(details);
  const items = new Map<string, Item>();
  const repositoryRows = new Map<string, ReactNode>();
  const provenanceRows = new Map<string, ReactNode>();
  const evidenceRecords = new Map<string, { status: string; provider: string; retrieved: string; assessed: string; snapshot: string; source: string | null; retries: (() => void)[] }>();
  const requirements = new Map<string, { name: string; requirement: string; scope: string }>();
  function add(category: string, identity: unknown, title: string, body: ReactNode) {
    const key = `${category}:${JSON.stringify(identity)}`;
    if (!items.has(key)) items.set(key, { key, title, body });
  }
  for (const { detail, evidence: row, failed, retry } of records) {
    const data = row?.snapshotId ? row.evidence : undefined;
    const project = data?.project;
    const checks = project?.scorecard;
    if (data) {
      const remainingChecks = checks?.checks?.filter(check => check.score < 0 || check.score > 3) ?? [];
      const repository = project?.projectKey?.id;
      const url = repositoryUrl(repository);
      add('repository-section', null, 'Repository & assessment', null);
      const repositoryKey = JSON.stringify([repository, checks?.overallScore, checks?.date, data.projectMapping, remainingChecks]);
      repositoryRows.set(repositoryKey, <tr key={repositoryKey}>
        <td>{url ? <a className="btn-link" href={url} target="_blank" rel="noopener noreferrer">{repository}</a> : 'Not provided'}</td>
        <td>{checks?.overallScore == null || checks.overallScore < 0 ? 'Not assessed' : `${checks.overallScore}/10`}</td>
        <td>{date(checks?.date)}</td><td>{label(data.projectMapping?.relationProvenance)}</td>
        <td>{remainingChecks.length > 0 ? <details><summary>View checks</summary><RepositoryChecks checks={remainingChecks} repository={repository} date={checks?.date} /></details> : 'No additional checks returned'}</td>
      </tr>);
      for (const attestation of data.version?.attestations ?? []) {
        add('provenance-section', null, 'Build provenance', null);
        const key = JSON.stringify(attestation);
        const source = repositoryUrl(attestation.sourceRepository);
        provenanceRows.set(key, <tr key={key}>
          <td>{attestation.type}</td><td>{attestation.verified ? 'Provider-verified' : 'Verification not established'}</td>
          <td>{source ? <a className="btn-link" href={source} target="_blank" rel="noopener noreferrer">{attestation.sourceRepository}</a> : attestation.sourceRepository || 'Not provided'}</td>
          <td className="mono">{attestation.commit || 'Not provided'}</td>
        </tr>);
      }
      for (const requirement of data.requirementRows ?? []) requirements.set(JSON.stringify([requirement.name, requirement.requirement, requirement.scope]), requirement);
      if (data.dependencyComparison) {
        const comparison = data.dependencyComparison;
        add('comparison', [comparison.identityComparisonComplete, comparison.upstreamOnly], 'Dependency comparison', <>
          <Row label="Comparison coverage">{comparison.identityComparisonComplete ? 'Complete for returned identities' : 'Partial'}</Row>
          <Row label="Upstream-only packages">{comparison.upstreamOnly.length}</Row>
          <p className="panel-caption">Upstream resolution is not observed installation evidence.</p>
        </>);
      }
      if (data.candidateEvidence) {
        const candidate = data.candidateEvidence;
        add('candidate', candidate, 'Candidate release evidence', <>
          <Row label="Candidate"><CandidateLink versionKey={candidate.versionKey} /></Row>
          <Row label="License declarations">{candidate.licenses?.join(', ') || 'Not provided'}</Row>
          <Row label="Deprecated">{candidate.isDeprecated ? 'Yes' : 'Not reported'}</Row>
          <Row label="Candidate advisories"><AdvisoryLinks items={candidate.advisoryKeys} /></Row>
        </>);
      }
    }
    for (const release of detail.eolReleases) add('release', [detail.eolSlug, release], 'Release history', <>
      <Row label="Product / cycle">{detail.eolSlug ?? detail.packageName} · {release.cycle}</Row>
      <Row label="Released">{release.releaseDate ?? 'Not provided'}</Row><Row label="EOL date">{release.eolDate ?? 'Not provided'}</Row>
      <Row label="Support ends">{release.supportEndDate ?? 'Not provided'}</Row><Row label="Latest release">{release.latestVersion ?? 'Not provided'}</Row>
      <Row label="Latest release date">{release.latestReleaseDate ?? 'Not provided'}</Row><Row label="LTS">{release.isLts ? 'Yes' : 'No'}</Row>
    </>);
    const status = failed ? 'Unavailable' : row?.snapshotId ? 'Enriched' : /not permitted|excluded by policy/i.test(row?.reason ?? '') ? 'Excluded by policy' : row?.state === 'FAILED' || row?.state === 'UNSUPPORTED' ? 'Unavailable' : 'Pending';
    const key = data?.version?.versionKey;
    const source = key ? `https://api.deps.dev/v3/systems/${encodeURIComponent(key.system)}/packages/${encodeURIComponent(key.name)}/versions/${encodeURIComponent(key.version)}` : null;
    const assessed = row?.snapshotId && row.assessedSnapshotId === row.snapshotId ? row.assessedAt ? date(row.assessedAt) : 'Current snapshot' : 'Pending or unavailable';
    const identity = JSON.stringify([row?.purl, row?.snapshotId, row?.checkedAt, row?.assessedSnapshotId, row?.assessedAt, data?.provider, source, status, row?.reason]);
    const existing = evidenceRecords.get(identity);
    if (existing) { if (failed) existing.retries.push(retry); }
    else evidenceRecords.set(identity, { status, provider: data?.provider || 'Not provided', retrieved: date(row?.checkedAt), assessed, snapshot: row?.snapshotId || 'Not provided', source, retries: failed ? [retry] : [] });
  }
  if (repositoryRows.size) items.set('repository-section:null', { key: 'repository-section:null', title: 'Repository & assessment', body:
    <div className="table-scroll"><table className="data-table"><thead><tr><th>Repository</th><th>Overall practices</th><th>Assessment date</th><th>Repository mapping</th><th>Additional checks</th></tr></thead>
      <tbody>{[...repositoryRows.values()]}</tbody>
    </table></div>
  });
  if (provenanceRows.size) items.set('provenance-section:null', { key: 'provenance-section:null', title: 'Build provenance', body:
    <div className="table-scroll"><table className="data-table"><thead><tr><th>Attestation</th><th>Verification</th><th>Build source</th><th>Commit</th></tr></thead>
      <tbody>{[...provenanceRows.values()]}</tbody>
    </table></div>
  });
  items.set('records', { key: 'records', title: 'Evidence records', body:
    <div className="table-scroll"><table className="data-table"><thead><tr><th>Coverage</th><th>Provider</th><th>Retrieved</th><th>Metadata assessed</th><th>Snapshot</th><th>Source</th></tr></thead>
      <tbody>{[...evidenceRecords.entries()].map(([key, record]) => <tr key={key}>
        <td>{record.status}</td><td>{record.provider}</td><td>{record.retrieved}</td><td>{record.assessed}</td><td className="mono">{record.snapshot}</td>
        <td>{record.source && <a className="btn-link" href={record.source} target="_blank" rel="noopener noreferrer">View source response ↗</a>}
          {record.retries.length > 0 && <button type="button" className="btn-link" onClick={() => record.retries.forEach(retry => retry())}>Retry evidence</button>}
          {!record.source && record.retries.length === 0 && 'Not available'}</td>
      </tr>)}</tbody>
    </table></div>
  });

  if (requirements.size) items.set('requirements', { key: 'requirements', title: 'Dependency declarations', body:
    <div className="table-scroll"><table className="data-table"><thead><tr><th>Package</th><th>Declared requirement</th><th>Scope</th></tr></thead>
      <tbody>{[...requirements.entries()].sort(([, a], [, b]) => a.name.localeCompare(b.name)).map(([key, requirement]) => <tr key={key}>
        <td>{requirement.name}</td><td>{requirement.requirement}</td><td>{requirement.scope}</td>
      </tr>)}</tbody>
    </table></div>
  });
  return <details className="panel package-security-card" aria-label="Additional details" open={open} onToggle={event => { if (event.target === event.currentTarget) setOpen(event.currentTarget.open); }}>
    <summary>Additional details</summary>
    <div className="cvd2-wf-cards component-additional-details">{[...items.values()].map((item, index) => <div className="cvd2-wf-card component-additional-item" key={item.key}>
      <div className="cvd2-wf-card-num" aria-hidden="true">{index + 1}</div><div className="cvd2-wf-card-body">
        <h5 className="cvd2-wf-card-title">{item.title}</h5>{item.body}
      </div>
    </div>)}</div>
  </details>;
}
