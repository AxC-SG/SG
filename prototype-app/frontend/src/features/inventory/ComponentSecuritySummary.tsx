import type { ReactNode } from 'react';
import { useComponentEvidence } from './useComponentEvidence';
import type { BomComponentDetail } from '../../api/client';
import type { Finding } from '../findings/types';
import { type PackageEvidence, type VersionKey } from '../package-intelligence/api';
import { AdvisoryLinks, CandidateLink, RepositoryChecks } from '../package-intelligence/PackageIntelligencePanel';

type ReviewSection = 'vulnerabilities' | 'findings' | 'lifecycle';
type RecordEvidence = { detail: BomComponentDetail; evidence?: PackageEvidence; findings?: Finding[]; failed: boolean; retry: () => void };
type Item = { key: string; title: string; description: ReactNode; records: RecordEvidence[]; action?: () => void };

function Items({ items }: { items: Item[] }) {
  return <div className="cvd2-wf-cards">{items.map((item, index) => <div className="cvd2-wf-card" key={item.key}>
    <div className="cvd2-wf-card-num" aria-hidden="true">{index + 1}</div>
    <div className="cvd2-wf-card-body">
      <div className="cvd2-wf-card-title-row">{item.action ? <button type="button" className="btn-link cvd2-wf-card-title" onClick={item.action}>{item.title}</button> : <span className="cvd2-wf-card-title">{item.title}</span>}</div>
      <div className="cvd2-wf-card-sub">{item.description}</div>
    </div>
  </div>)}</div>;
}

function groupRecords(records: RecordEvidence[], key: (record: RecordEvidence) => string): RecordEvidence[][] {
  const groups = new Map<string, RecordEvidence[]>();
  for (const record of records) {
    const value = key(record);
    groups.set(value, [...(groups.get(value) ?? []), record]);
  }
  return [...groups.values()];
}

/** Aggregate only evidence belonging to each exact application/version component ID. */
export function ComponentSecuritySummary({ details, findingsByComponent, onReview, remediationOnly = false, contentOnly = false }: {
  details: BomComponentDetail[];
  remediationOnly?: boolean;
  contentOnly?: boolean;
  findingsByComponent: Map<string, Finding[] | undefined>;
  onReview: (section: ReviewSection) => void;
}) {
  const records: RecordEvidence[] = useComponentEvidence(details).map(record => ({ ...record, findings: findingsByComponent.get(record.detail.componentId) }));
  const attention: Item[] = [];
  const remediation: Item[] = [];
  const applicable = records.filter(record => record.detail.cves.some(cve => cve.applicabilityState === 'APPLICABLE'));
  if (applicable.length) {
    const cves = new Set(applicable.flatMap(record => record.detail.cves.filter(cve => cve.applicabilityState === 'APPLICABLE').map(cve => cve.externalId)));
    attention.push({ key: 'vulnerabilities', title: 'Review applicable vulnerabilities', description: `${cves.size} distinct applicable ${cves.size === 1 ? 'vulnerability' : 'vulnerabilities'}.`, records: applicable, action: () => onReview('vulnerabilities') });
    remediation.push({ key: 'vulnerabilities', title: 'Address applicable vulnerabilities', description: 'Confirm advisory fixed-version ranges before choosing an upgrade.', records: applicable, action: () => onReview('vulnerabilities') });
  }
  const open = records.filter(record => record.findings?.length);
  if (open.length) {
    const count = new Set(open.flatMap(record => record.findings!.map(finding => finding.id))).size;
    attention.push({ key: 'findings', title: 'Review open findings', description: `${count} distinct open ${count === 1 ? 'finding' : 'findings'}.`, records: open, action: () => onReview('findings') });
    remediation.push({ key: 'findings', title: 'Resolve open findings', description: 'Verify the affected application/version after remediation before closing findings.', records: open, action: () => onReview('findings') });
  }
  const eol = records.filter(record => record.detail.isEol);
  if (eol.length) {
    attention.push({ key: 'eol', title: 'Replace EOL versions', description: 'These versions are end-of-life.', records: eol, action: () => onReview('lifecycle') });
    remediation.push({ key: 'eol', title: 'Move EOL versions to supported releases', description: 'Choose a supported release and validate application compatibility.', records: eol });
  }
  const ready = records.filter(record => record.evidence?.snapshotId);
  for (const group of groupRecords(ready.filter(record => record.evidence?.evidence.version?.isDeprecated), record => record.evidence?.evidence.version?.deprecatedReason || 'The provider reports deprecation.')) {
    const reason = group[0].evidence!.evidence.version?.deprecatedReason || 'The provider reports deprecation.';
    attention.push({ key: `deprecated:${reason}`, title: 'Replace deprecated versions', description: reason, records: group });
    remediation.push({ key: `deprecated:${reason}`, title: 'Choose a maintained replacement', description: reason, records: group });
  }
  const advisoryGroups = new Map<string, RecordEvidence[]>();
  for (const record of ready) for (const id of new Set(record.evidence!.evidence.version?.advisoryKeys?.map(item => item.id) ?? [])) {
    advisoryGroups.set(id, [...(advisoryGroups.get(id) ?? []), record]);
  }
  if (advisoryGroups.size) attention.push({ key: 'advisories', title: 'Review upstream advisories', description: <><AdvisoryLinks items={[...advisoryGroups.keys()].sort().map(id => ({ id }))} /><p className="panel-caption">References only; version applicability requires assessment.</p></>, records: [...new Map([...advisoryGroups.values()].flat().map(record => [record.detail.componentId, record])).values()] });
  const weak = (record: RecordEvidence) => record.evidence?.evidence.project?.scorecard?.checks?.filter(check => check.score >= 0 && check.score <= 3) ?? [];
  for (const group of groupRecords(ready.filter(record => weak(record).length), record => JSON.stringify([record.evidence?.evidence.project?.projectKey, record.evidence?.evidence.project?.scorecard?.date, weak(record)]))) {
    const data = group[0].evidence!.evidence;
    const key = `repository:${JSON.stringify([data.project?.projectKey, data.project?.scorecard?.date, weak(group[0])])}`;
    attention.push({ key, title: 'Repository security gaps', description: <RepositoryChecks checks={weak(group[0])} repository={data.project?.projectKey?.id} date={data.project?.scorecard?.date} />, records: group });
  }
  const repositoryGaps = ready.filter(record => weak(record).length);
  if (repositoryGaps.length) remediation.push({ key: 'repository', title: 'Review upstream repository practices', description: 'Review the Scorecard gaps before adopting a replacement release.', records: repositoryGaps });
  const gaps = ready.filter(record => record.evidence!.evidence.warnings?.length || !record.evidence!.evidence.version?.attestations?.some(item => item.verified));
  for (const group of groupRecords(gaps, record => JSON.stringify(record.evidence!.evidence.warnings ?? []))) {
    const warnings = group[0].evidence!.evidence.warnings;
    attention.push({ key: `gaps:${JSON.stringify(warnings ?? [])}`, title: 'Review supply chain evidence gaps', description: warnings?.length ? warnings.map(value => value.replace(/_/g, ' ').toLowerCase()).join(', ') : 'Verified build provenance was not returned. This is missing evidence, not a failed verification.', records: group });
  }
  if (gaps.length) remediation.push({ key: 'provenance', title: 'Verify replacement provenance', description: 'Confirm source and build attestations for the release you plan to adopt.', records: gaps });
  const candidates = new Map<string, { record: RecordEvidence; key: VersionKey }[]>();
  for (const record of ready) for (const candidate of record.evidence!.evidence.upgradeCandidates ?? []) {
    if (!candidate.versionKey?.system || !candidate.versionKey.name || !candidate.versionKey.version) continue;
    const key = JSON.stringify(candidate.versionKey);
    candidates.set(key, [...(candidates.get(key) ?? []), { record, key: candidate.versionKey }]);
  }
  for (const [key, group] of candidates) remediation.push({ key: `candidate:${key}`, title: 'Evaluate upgrade candidate', description: <><CandidateLink versionKey={group[0].key} /><p className="panel-caption">Confirm advisory fixes and compatibility; this candidate is not a confirmed fix.</p></>, records: [...new Map(group.map(item => [item.record.detail.componentId, item.record])).values()] });
  const excluded = (record: RecordEvidence) => /not permitted|excluded by policy/i.test(record.evidence?.reason ?? '');
  const coverage = records.filter(record => record.failed || !record.evidence?.snapshotId);
  for (const group of groupRecords(coverage, record => record.failed ? 'failed' : excluded(record) ? 'excluded' : record.evidence?.state === 'FAILED' || record.evidence?.state === 'UNSUPPORTED' ? 'unavailable' : 'pending')) {
    const record = group[0];
    const state = record.failed ? 'failed' : excluded(record) ? 'excluded' : record.evidence?.state === 'FAILED' || record.evidence?.state === 'UNSUPPORTED' ? 'unavailable' : 'pending';
    const title = state === 'excluded' ? 'Package evidence excluded by policy' : state === 'failed' || state === 'unavailable' ? 'Package evidence unavailable' : 'Package evidence pending';
    attention.push({ key: `coverage:${state}`, title, description: state === 'excluded' ? 'External enrichment is excluded for these records. Vulnerability evaluation remains separate.' : state === 'failed' ? <><span>Evidence could not be loaded. </span><button type="button" className="btn-link" onClick={() => group.forEach(item => item.retry())}>Retry package evidence</button></> : 'Enrichment coverage is incomplete; no safety conclusion can be drawn.', records: group });
  }
  const missingFindings = records.filter(record => record.findings === undefined);
  if (missingFindings.length) attention.push({ key: 'finding-coverage', title: 'Finding coverage incomplete', description: 'Finding data is loading or unavailable for these records.', records: missingFindings });
  if (!remediation.length) remediation.push({ key: 'assessment', title: 'Confirm assessment coverage', description: 'Review advisory applicability before planning a security upgrade.', records });
  const visibleRemediation = remediationOnly ? remediation.filter(item => item.key !== 'repository' && item.key !== 'provenance').map(item => ({ ...item, action: undefined })) : remediation;
  const recommendationContent = <><Items items={visibleRemediation} />{remediationOnly && coverage.length > 0 && <p className="panel-caption">Some package intelligence is pending, unavailable, or excluded by policy. Recommendations may be incomplete. {coverage.some(record => record.failed) && <button type="button" className="btn-link" onClick={() => coverage.forEach(record => record.retry())}>Retry package evidence</button>}</p>}<p className="panel-caption">After changes, regenerate the SBOM and rerun application tests and vulnerability assessment.</p></>;
  if (contentOnly) return recommendationContent;
  return <>
    {!remediationOnly && <section className="panel package-security-card" aria-label="Needs Attention"><h4>Needs Attention</h4><Items items={attention} />{!attention.length && <p>No attention signals returned for the selected versions. This does not establish safety.</p>}</section>}
    <section className="panel package-security-card" aria-label="Remediation recommendation"><h4>Remediation recommendation</h4>{recommendationContent}</section>
  </>;
}
