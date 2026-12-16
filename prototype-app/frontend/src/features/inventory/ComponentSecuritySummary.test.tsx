import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { BomComponentDetail } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import type { Finding } from '../findings/types';
import { packageIntelligence, type PackageEvidence } from '../package-intelligence/api';
import { ComponentSecuritySummary } from './ComponentSecuritySummary';
const actor = { tenantId: 'tenant-a', roles: ['SECURITY_ANALYST'] } as ActorContext;
const detail = (id: string, version: string, app: string, state = 'APPLICABLE', isEol = false) => ({
  componentId: id, packageName: 'acorn', version, assetName: app, assetId: app, isEol,
  cves: [{ cveId: 'cve-a', externalId: 'CVE-2026-0001', applicabilityState: state, severity: 'HIGH' }],
} as BomComponentDetail);
const evidence = (id: string, data: PackageEvidence['evidence']): PackageEvidence => ({ componentId: id, purl: `pkg:npm/acorn@${id}`, state: 'PUBLISHED', reason: '', snapshotId: `snapshot-${id}`, checkedAt: null, evidence: data });
function renderSummary(details: BomComponentDetail[], findings = new Map<string, Finding[] | undefined>(details.map(item => [item.componentId, []]))) {
  const review = vi.fn();
  renderWithProviders(<ActorContextState.Provider value={actor}><ComponentSecuritySummary details={details} findingsByComponent={findings} onReview={review} /></ActorContextState.Provider>);
  return review;
}
const card = (region: HTMLElement, title: string) => within(region).getByText(title).closest('.cvd2-wf-card') as HTMLElement;
afterEach(() => vi.restoreAllMocks());
describe('security summaries across component versions', () => {
  it('deduplicates common evidence and candidates while showing each issue’s exact versions and applications', async () => {
    const details = [detail('one', '8.16.0', 'Kanra', 'APPLICABLE', true), detail('two', '8.19.0', 'Scoutgrid'), detail('three', '8.19.0', 'Other', 'UNKNOWN')];
    const shared = { version: { advisoryKeys: [{ id: 'GHSA-aaaa-bbbb-cccc' }, { id: 'CVE-2026-1234' }], attestations: [{ type: 'build', verified: true }] },
      project: { projectKey: { id: 'github.com/example/acorn' }, scorecard: { date: '2026-12-01', checks: [{ name: 'Code-Review', score: 2 }] } },
      upgradeCandidates: [{ versionKey: { system: 'NPM', name: 'acorn', version: '9.0.0' } }] };
    vi.spyOn(packageIntelligence, 'read').mockImplementation(async (_kind, id) => [evidence(id, id === 'three' ? { version: { attestations: [{ type: 'build', verified: true }] } } : { ...shared, version: { ...shared.version, isDeprecated: id === 'one', deprecatedReason: 'Use a maintained release.' } })]);
    const findings = new Map<string, Finding[]>([['one', [{ id: 'finding-one' } as Finding]], ['two', []], ['three', []]]);
    const review = renderSummary(details, findings);
    await screen.findByText('Repository security gaps');
    const attention = screen.getByRole('region', { name: 'Needs Attention' });
    const remediation = screen.getByRole('region', { name: 'Remediation recommendation' });
    expect(within(attention).queryByText(/Affected versions:/)).not.toBeInTheDocument();
    expect(within(remediation).queryByText(/Affected versions:/)).not.toBeInTheDocument();
    expect(within(attention).getAllByText('Repository security gaps')).toHaveLength(1);
    expect(within(attention).getByRole('link', { name: 'Open Scorecard report ↗' })).toHaveAttribute('target', '_blank');
    expect(within(card(attention, 'Review applicable vulnerabilities')).getByText('1 distinct applicable vulnerability.')).toBeInTheDocument();
    expect(within(attention).getAllByRole('link', { name: 'GHSA-aaaa-bbbb-cccc' })).toHaveLength(1);
    const advisories = card(attention, 'Review upstream advisories');
    expect(within(advisories).getAllByRole('link')).toHaveLength(2);
    expect(within(advisories).getByRole('link', { name: 'CVE-2026-1234' })).toHaveAttribute('target', '_blank');
    expect(within(advisories).queryByText(/Affected versions:/)).not.toBeInTheDocument();
    expect(within(attention).queryByText('Review upstream advisory', { exact: true })).not.toBeInTheDocument();
    expect(within(remediation).getAllByRole('link', { name: 'Investigate acorn@9.0.0' })).toHaveLength(1);
    fireEvent.click(within(attention).getByRole('button', { name: 'Review applicable vulnerabilities' }));
    expect(review).toHaveBeenCalledWith('vulnerabilities');
    expect(packageIntelligence.read).toHaveBeenCalledWith('components', 'one');
    expect(packageIntelligence.read).toHaveBeenCalledWith('components', 'two');
    expect(packageIntelligence.read).toHaveBeenCalledWith('components', 'three');
  });
  it('keeps different repository assessments and candidate targets scoped to their source versions', async () => {
    vi.spyOn(packageIntelligence, 'read').mockImplementation(async (_kind, id) => [evidence(id, {
      version: { attestations: [{ type: 'build', verified: true }] },
      project: { projectKey: { id: 'github.com/example/acorn' }, scorecard: { date: '2026-12-01', checks: [{ name: 'Code-Review', score: id === 'one' ? 0 : 3 }] } },
      upgradeCandidates: [{ versionKey: { system: 'NPM', name: 'acorn', version: id === 'one' ? '3.0' : '4.0' } }],
    })]);
    renderSummary([detail('one', '1.0', 'Kanra', 'UNKNOWN'), detail('two', '2.0', 'Scoutgrid', 'UNKNOWN')]);
    await screen.findByRole('link', { name: 'Investigate acorn@4.0' });
    const attention = screen.getByRole('region', { name: 'Needs Attention' });
    const cards = within(attention).getAllByText('Repository security gaps').map(title => title.closest('.cvd2-wf-card') as HTMLElement);
    expect(cards).toHaveLength(2);
    expect(within(cards[0]).getByText('0/10')).toBeInTheDocument();
    expect(within(cards[1]).getByText('3/10')).toBeInTheDocument();
    const candidate = screen.getByRole('link', { name: 'Investigate acorn@3.0' }).closest('.cvd2-wf-card') as HTMLElement;
    expect(within(candidate).queryByText('Affected versions: 1.0, 2.0')).not.toBeInTheDocument();
    const other = screen.getByRole('link', { name: 'Investigate acorn@4.0' }).closest('.cvd2-wf-card') as HTMLElement;
    expect(other).not.toBe(candidate);
    expect(within(candidate).queryByRole('link', { name: 'Investigate acorn@4.0' })).not.toBeInTheDocument();
    expect(within(other).queryByText(/Affected versions:/)).not.toBeInTheDocument();
  });
  it('distinguishes unavailable, excluded and pending evidence, and never invents a provenance failure', async () => {
    vi.spyOn(packageIntelligence, 'read').mockImplementation(async (_kind, id) => {
      if (id === 'failed') throw new Error('unavailable');
      return [{ componentId: id, purl: null, state: id === 'private' ? 'UNSUPPORTED' : 'PENDING', reason: id === 'private' ? 'External lookup is not permitted for this package' : 'Pending', snapshotId: null, checkedAt: null, evidence: {} }];
    });
    renderSummary([detail('private', '1.0', 'Internal', 'UNKNOWN'), detail('failed', '2.0', 'Public', 'UNKNOWN'), detail('pending', '3.0', 'Pending', 'UNKNOWN')]);
    await screen.findByText('Package evidence excluded by policy');
    const attention = screen.getByRole('region', { name: 'Needs Attention' });
    await within(attention).findByText('Package evidence unavailable');
    expect(within(attention).getByText('Package evidence pending')).toBeInTheDocument();
    expect(within(attention).queryByText('Review supply chain evidence gaps')).not.toBeInTheDocument();
    expect(within(attention).queryByText('Review applicable vulnerabilities')).not.toBeInTheDocument();
    vi.mocked(packageIntelligence.read).mockImplementationOnce(async () => [evidence('failed', { version: { attestations: [{ type: 'build', verified: true }] } })]);
    fireEvent.click(within(attention).getByRole('button', { name: 'Retry package evidence' }));
    await waitFor(() => expect(within(attention).queryByText('Package evidence unavailable')).not.toBeInTheDocument());
    expect(within(attention).getByText('Package evidence excluded by policy')).toBeInTheDocument();
  });
});
