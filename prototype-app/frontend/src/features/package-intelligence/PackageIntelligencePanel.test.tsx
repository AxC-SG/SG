import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../../test/test-utils';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { PackageIntelligencePanel, Evidence } from './PackageIntelligencePanel';
import { packageIntelligence, type PackageEvidence } from './api';
vi.mock('./PackageDependencyGraph', () => ({ default: () => <div>Visible dependency graph</div> }));
vi.mock('./api', () => ({ packageIntelligence: { read: vi.fn(), refresh: vi.fn(), policy: vi.fn(), savePolicy: vi.fn() } }));
const actor = { tenantId: 'tenant-a', roles: ['SECURITY_ANALYST'] } as ActorContext;
const row: PackageEvidence = { componentId: 'one', purl: 'pkg:npm/example@1', state: 'PENDING', reason: 'Package evidence has not been requested', snapshotId: null, checkedAt: null, evidence: {} };
function open() { const details = screen.getByText('Package intelligence').closest('details')!; details.open = true; fireEvent(details, new Event('toggle')); }
afterEach(() => vi.resetAllMocks());
describe('Package intelligence', () => {
  it('loads lazily and permits a first refresh when evidence is not requested', async () => {
    vi.mocked(packageIntelligence.read).mockResolvedValue([row]);vi.mocked(packageIntelligence.refresh).mockResolvedValue({});
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageIntelligencePanel subjectId="one" kind="software" /></ActorContextState.Provider>);
    expect(packageIntelligence.read).not.toHaveBeenCalled();open();
    expect(await screen.findByRole('heading', { name: 'Needs Attention' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh package evidence' }));
    await waitFor(() => expect(packageIntelligence.refresh).toHaveBeenCalledWith('software', 'one'));
    expect(await screen.findByText(/Refresh request processed/)).toBeInTheDocument();
  });
  it('uses the same tenant-scoped evidence workflow for infra identities', async () => {
    vi.mocked(packageIntelligence.read).mockResolvedValue([]);
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageIntelligencePanel subjectId="software" kind="software" /></ActorContextState.Provider>);open();
    expect(await screen.findByText(/No active software package mappings/)).toBeInTheDocument();
    expect(packageIntelligence.read).toHaveBeenCalledWith('software', 'software');
  });
  it('distinguishes unavailable provenance and candidate upgrades from verified safety', () => {
    renderWithProviders(<Evidence row={{ ...row, state: 'PARTIAL', snapshotId: 'snapshot', evidence: { version: { licenses: ['MIT'] }, upgradeCandidates: [{ versionKey: { system: 'NPM', name: 'example', version: '2' } }], warnings: ['GRAPH_UNAVAILABLE'] } }} />);
    expect(screen.getByText('No attestation details available.')).toBeInTheDocument();
    expect(screen.getByText(/candidates are not confirmed fixes/)).toBeInTheDocument();
    expect(screen.getAllByText(/None returned; this is not proof of safety/).length).toBeGreaterThan(0);
    expect(screen.getAllByRole('link', { name: 'Investigate example@2' })).toHaveLength(1);
    for (const link of screen.getAllByRole('link', { name: 'Investigate example@2' })) {
      expect(link).toHaveAttribute('href', 'https://deps.dev/npm/example/2');
      expect(link).toHaveAttribute('target', '_blank');
      expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    }
    expect(screen.getByText('Not provided by deps.dev')).toBeInTheDocument();
    expect(screen.getByText(/No repository scorecard was returned/)).toBeInTheDocument();
  });
  it('shows security priorities and dependency graph by default, with safe advisory links', async () => {
    vi.mocked(packageIntelligence.read).mockResolvedValue([{ ...row, state: 'PUBLISHED', snapshotId: 'snapshot', evidence: {
      version: { advisoryKeys: [{ id: 'GHSA-abcd-1234-5678' }, { id: 'CVE-2026-1234' }], isDeprecated: true },
      upstreamGraph: { nodes: [{ versionKey: { system: 'NPM', name: 'example', version: '1' } }] },
    } }]);
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageIntelligencePanel subjectId="one" expanded /></ActorContextState.Provider>);
    expect(await screen.findByRole('heading', { name: 'Needs Attention' })).toBeInTheDocument();
    expect(await screen.findByText('Visible dependency graph')).toBeInTheDocument();
    expect(screen.getByText('Additional details').closest('details')).not.toHaveAttribute('open');
    for (const link of screen.getAllByRole('link', { name: 'GHSA-abcd-1234-5678' })) {
      expect(link).toHaveAttribute('href', 'https://github.com/advisories/GHSA-abcd-1234-5678');
      expect(link).toHaveAttribute('target', '_blank');
      expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    }
  });
  it.each([true, false])('keeps package intelligence visible when nested details toggle (expanded=%s)', async (expanded) => {
    vi.mocked(packageIntelligence.read).mockResolvedValue([{ ...row, state: 'PUBLISHED', snapshotId: 'snapshot', evidence: { version: { licenses: ['MIT'] } } }]);
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageIntelligencePanel subjectId="one" expanded={expanded} /></ActorContextState.Provider>);
    if (!expanded) open();
    const details = (await screen.findByText('Additional details')).closest('details')!;
    for (const value of [true, false, true]) {
      details.open = value;
      fireEvent(details, new Event('toggle', { bubbles: true }));
      expect(screen.getByRole('heading', { name: 'Needs Attention' })).toBeInTheDocument();
      expect(screen.getByText('Additional details').closest('details')).toHaveProperty('open', value);
      expect(screen.getByText('Evidence record')).toBeInTheDocument();
    }
  });
  it('uses applicable component assessments for attention actions even without package coverage', () => {
    const review = vi.fn();
    renderWithProviders(<Evidence row={row} securityContext={{ applicableCount: 2, criticalCount: 1, highCount: 1, findingCount: 3, isEol: true, onReview: review }} />);
    fireEvent.click(screen.getByRole('button', { name: /Review applicable vulnerabilities/ }));
    expect(review).toHaveBeenLastCalledWith('vulnerabilities');
    fireEvent.click(screen.getByRole('button', { name: /Review open findings/ }));
    expect(review).toHaveBeenLastCalledWith('findings');
    fireEvent.click(screen.getByRole('button', { name: /Replace the EOL version/ }));
    expect(review).toHaveBeenLastCalledWith('lifecycle');
    expect(screen.getByRole('heading', { name: 'Remediation recommendation' })).toBeInTheDocument();
    expect(screen.getByText(/No candidate available/)).toBeInTheDocument();
  });
  it('explains repository check scores separately from component vulnerabilities and links the source', () => {
    renderWithProviders(<Evidence row={{ ...row, snapshotId: 'snapshot', evidence: { project: { projectKey: { id: 'github.com/example/project' }, scorecard: { date: '2026-12-14', checks: [
      { name: 'Token-Permissions', score: 0, reason: 'Excessive token permissions' },
      { name: 'Fuzzing', score: -1 }, { name: 'Security-Policy', score: 8 },
    ] } } } }} />);
    const attention = within(screen.getByRole('region', { name: 'Needs Attention' }));
    expect(attention.getByText('Repository security gaps')).toBeInTheDocument();
    expect(attention.getByText('Limited workflow token permissions')).toBeInTheDocument();
    expect(attention.queryByText('Automated testing with unexpected inputs')).not.toBeInTheDocument();
    expect(attention.getByText('Repository practices · not component CVEs')).toBeInTheDocument();
    const tooltip = attention.getAllByLabelText(/Token-Permissions: 0\/10/)[0];
    expect(tooltip).toHaveAttribute('tabindex', '0');
    expect(tooltip).toHaveAccessibleName(/Higher is better.*Provider explanation: Excessive token permissions/);
    const link = attention.getByRole('link', { name: /Open Scorecard report/ });
    expect(link).toHaveAttribute('href', 'https://scorecard.dev/viewer/?uri=github.com%2Fexample%2Fproject');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });
  it('keeps additional details categorized without repeating prioritization content', () => {
    renderWithProviders(<Evidence row={{ ...row, snapshotId: 's1', evidence: { version: { advisoryKeys: [{ id: 'GHSA-abcd-1234-5678' }], isDeprecated: true }, project: { scorecard: { checks: [{ name: 'Token-Permissions', score: 0 }] } }, upgradeCandidates: [{ versionKey: { system: 'NPM', name: 'example', version: '2' } }] } }} />);
    const additional = screen.getByText('Additional details').closest('details')!;
    expect(within(additional).getByText('Repository & assessment')).toBeInTheDocument();
    expect(within(additional).getByText('Build provenance')).toBeInTheDocument();
    expect(within(additional).getByText('Evidence record')).toBeInTheDocument();
    expect(within(additional).queryByText('Limited workflow token permissions')).not.toBeInTheDocument();
    expect(within(additional).queryByText('GHSA-abcd-1234-5678')).not.toBeInTheDocument();
    expect(within(additional).queryByText('example@2')).not.toBeInTheDocument();
    expect(additional.querySelectorAll('details')).toHaveLength(0);
  });
  it.each([
    ['ENRICHED', 'snapshot', 'Package metadata available', 'Enriched'],
    ['PARTIAL', 'snapshot', 'Partial coverage', 'Enriched'],
    ['PENDING', null, 'Awaiting fetch', 'Pending'],
    ['UNSUPPORTED', null, 'External lookup is not permitted for this package', 'Excluded by policy'],
  ])('shows simplified component enrichment status for %s', async (state, snapshotId, reason, expected) => {
    vi.mocked(packageIntelligence.read).mockResolvedValue([{ ...row, state: state!, snapshotId, reason: reason! }]);
    renderWithProviders(<ActorContextState.Provider value={{ ...actor, roles: ['TENANT_ADMIN'] }}><PackageIntelligencePanel subjectId="one" expanded /></ActorContextState.Provider>);
    expect(await screen.findByText(expected!)).toBeInTheDocument();
    expect(screen.queryByText('External lookup policy')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save lookup policy' })).not.toBeInTheDocument();
    expect(packageIntelligence.policy).not.toHaveBeenCalled();
  });
  it('shows provider errors without clearing tenant context', async () => {
    vi.mocked(packageIntelligence.read).mockRejectedValue(new Error('offline'));
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageIntelligencePanel subjectId="one" /></ActorContextState.Provider>);open();
    expect(await screen.findByRole('alert')).toHaveTextContent('Package evidence is unavailable');
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});
