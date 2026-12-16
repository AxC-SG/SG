import { fireEvent, screen, within, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { BomComponentDetail } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { packageIntelligence, type PackageEvidence } from '../package-intelligence/api';
import { ComponentAdditionalDetails } from './ComponentAdditionalDetails';
const actor = { tenantId: 'tenant-one', roles: ['SECURITY_ANALYST'] } as ActorContext;
const detail = (id: string, version: string, app: string) => ({ componentId: id, packageName: 'acorn', version, assetName: app, eolSlug: null, eolReleases: [] } as unknown as BomComponentDetail);
function open() { const panel = screen.getByText('Additional details').closest('details')!; panel.open = true; fireEvent(panel, new Event('toggle')); return panel; }
afterEach(() => vi.restoreAllMocks());
describe('Additional details across component versions', () => {
  it('combines metadata without version labels and preserves distinct evidence in one table', async () => {
    const shared: PackageEvidence['evidence'] = {
      provider: 'deps.dev', project: { projectKey: { id: 'github.com/example/acorn' }, scorecard: { overallScore: 8, date: '2026-12-01', checks: [{ name: 'Code-Review', score: 0 }, { name: 'Fuzzing', score: 8 }] } },
      version: { attestations: [{ type: 'build', verified: true, sourceRepository: 'github.com/example/acorn', commit: 'abc123' }] },
      requirementRows: [{ name: 'child', requirement: '^1.0', scope: 'runtime' }],
      candidateEvidence: { versionKey: { system: 'NPM', name: 'acorn', version: '9.0.0' }, licenses: ['MIT'], advisoryKeys: [{ id: 'GHSA-aaaa-bbbb-cccc' }] },
    };
    vi.spyOn(packageIntelligence, 'read').mockImplementation(async (_kind, id) => [{ componentId: id, purl: `pkg:npm/acorn@${id}`, state: 'PUBLISHED', reason: '', snapshotId: `snapshot-${id}`, checkedAt: '2026-12-01T00:00:00Z', evidence: id === 'three' ? { ...shared, requirementRows: [{ name: 'child', requirement: '^2.0', scope: 'runtime' }], project: { projectKey: { id: 'github.com/internal/acorn' } } } : shared }]);
    renderWithProviders(<ActorContextState.Provider value={actor}><ComponentAdditionalDetails details={[detail('one', '8.16.0', 'Kanra'), detail('two', '8.19.0', 'Scoutgrid'), detail('three', '8.19.0', 'Internal')]} /></ActorContextState.Provider>);
    const panel = open();
    await within(panel).findByText('abc123');
    const build = within(panel).getByText('Build provenance').closest('.cvd2-wf-card') as HTMLElement;
    expect(within(build).queryByText(/^Versions:/)).not.toBeInTheDocument();
    expect(within(panel).queryByText(/^(Kanra|Scoutgrid|Internal)$/)).not.toBeInTheDocument();
    expect(within(panel).getAllByText('Build provenance')).toHaveLength(1);
    expect(within(panel).getAllByText('Repository & assessment')).toHaveLength(1);
    const repositories = within(panel).getByText('Repository & assessment').closest('.cvd2-wf-card') as HTMLElement;
    expect(within(repositories).getAllByRole('row')).toHaveLength(3);
    expect(within(build).getAllByRole('row')).toHaveLength(2);
    const declarations = within(panel).getByText('Dependency declarations').closest('.cvd2-wf-card') as HTMLElement;
    expect(within(declarations).getAllByRole('row')).toHaveLength(3);
    expect(within(declarations).getByRole('cell', { name: '^1.0' })).toBeInTheDocument();
    expect(within(declarations).getByRole('cell', { name: '^2.0' })).toBeInTheDocument();
    expect(within(declarations).queryByText(/^Versions:/)).not.toBeInTheDocument();
    expect(within(panel).getAllByText('Evidence records')).toHaveLength(1);
    const records = within(panel).getByText('Evidence records').closest('.cvd2-wf-card') as HTMLElement;
    expect(within(records).getAllByRole('row')).toHaveLength(4);
    expect(within(records).queryByRole('columnheader', { name: 'Version' })).not.toBeInTheDocument();
    expect(within(records).queryByRole('columnheader', { name: 'Application' })).not.toBeInTheDocument();
    expect(within(panel).getByText('snapshot-one')).toBeInTheDocument();
    expect(within(panel).getByText('snapshot-two')).toBeInTheDocument();
    expect(within(panel).getAllByRole('link', { name: 'Investigate acorn@9.0.0' })).toHaveLength(1);
    expect(within(panel).getByRole('link', { name: 'GHSA-aaaa-bbbb-cccc' })).toHaveAttribute('target', '_blank');
    // Low-scoring practices already appear in Needs Attention; don't repeat them here.
    expect(within(panel).queryByText('Changes reviewed before merging')).not.toBeInTheDocument();
    expect(within(panel).getByText('Automated testing with unexpected inputs')).toBeInTheDocument();
    expect(panel).toHaveAttribute('open');
  });
  it('retains differing assessments and attestations in single sections when the version scope changes', async () => {
    const one = detail('one', '1.0', 'App A');
    const two = detail('two', '2.0', 'App B');
    vi.spyOn(packageIntelligence, 'read').mockImplementation(async (_kind, id) => [{ componentId: id, purl: null, state: 'PUBLISHED', reason: '', snapshotId: id, checkedAt: null,
      evidence: { project: { projectKey: { id: 'github.com/example/acorn' }, scorecard: { overallScore: id === 'one' ? 8 : 6, date: id === 'one' ? '2026-12-01' : '2026-12-02' } },
        version: { attestations: [{ type: 'build', verified: id === 'one', sourceRepository: 'github.com/example/acorn', commit: id === 'one' ? 'commit-one' : 'commit-two' }] } } }]);
    const { rerender } = renderWithProviders(<ActorContextState.Provider value={actor}><ComponentAdditionalDetails details={[one, two]} /></ActorContextState.Provider>);
    const panel = open();
    await within(panel).findByText('commit-two');
    const section = (name: string) => within(panel).getByText(name).closest('.cvd2-wf-card') as HTMLElement;
    expect(within(panel).getAllByText('Repository & assessment')).toHaveLength(1);
    expect(within(panel).getAllByText('Build provenance')).toHaveLength(1);
    expect(within(section('Repository & assessment')).getAllByRole('row')).toHaveLength(3);
    expect(within(section('Build provenance')).getAllByRole('row')).toHaveLength(3);
    expect(within(section('Build provenance')).getByRole('cell', { name: 'Verification not established' })).toBeInTheDocument();
    rerender(<ActorContextState.Provider value={actor}><ComponentAdditionalDetails details={[one]} /></ActorContextState.Provider>);
    await waitFor(() => expect(within(section('Build provenance')).queryByText('commit-two')).not.toBeInTheDocument());
    expect(within(section('Build provenance')).getAllByRole('row')).toHaveLength(2);
    expect(within(section('Repository & assessment')).getAllByRole('row')).toHaveLength(2);
    expect(within(section('Repository & assessment')).getByText('8/10')).toBeInTheDocument();
    expect(within(section('Repository & assessment')).queryByText('6/10')).not.toBeInTheDocument();
    expect(panel).toHaveAttribute('open');
  });
  it('deduplicates identical evidence rows while retaining source response links', async () => {
    vi.spyOn(packageIntelligence, 'read').mockImplementation(async (_kind, id) => [{ componentId: id, purl: 'pkg:npm/acorn@8.16.0', state: 'PUBLISHED', reason: '', snapshotId: 'shared-snapshot', checkedAt: '2026-12-01T00:00:00Z', assessedSnapshotId: 'shared-snapshot', assessedAt: '2026-12-01T00:00:00Z', evidence: { provider: 'deps.dev', version: { versionKey: { system: 'NPM', name: 'acorn', version: '8.16.0' } } } }]);
    renderWithProviders(<ActorContextState.Provider value={actor}><ComponentAdditionalDetails details={[detail('one', '8.16.0', 'Kanra'), detail('two', '8.16.0', 'Scoutgrid')]} /></ActorContextState.Provider>);
    const panel = open();
    await within(panel).findByText('shared-snapshot');
    const records = within(panel).getByText('Evidence records').closest('.cvd2-wf-card') as HTMLElement;
    expect(within(records).getAllByRole('row')).toHaveLength(2);
    const link = within(records).getByRole('link', { name: 'View source response ↗' });
    expect(link).toHaveAttribute('href', 'https://api.deps.dev/v3/systems/NPM/packages/acorn/versions/8.16.0');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });
  it('keeps missing coverage explicit and lets failed evidence rows be retried', async () => {
    const read = vi.spyOn(packageIntelligence, 'read').mockImplementation(async (_kind, id) => {
      if (id === 'failed') throw new Error('unavailable');
      return [{ componentId: id, purl: null, state: 'UNSUPPORTED', reason: 'External lookup is not permitted', snapshotId: null, checkedAt: null, evidence: {} }];
    });
    renderWithProviders(<ActorContextState.Provider value={actor}><ComponentAdditionalDetails details={[detail('failed', '1.0', 'App A'), detail('private', '2.0', 'App B')]} /></ActorContextState.Provider>);
    const panel = open();
    await within(panel).findByRole('button', { name: 'Retry evidence' });
    expect(within(panel).getByRole('cell', { name: 'Excluded by policy' })).toBeInTheDocument();
    expect(within(panel).queryByText(/^Versions:/)).not.toBeInTheDocument();
    read.mockImplementationOnce(async () => []);
    fireEvent.click(within(panel).getByRole('button', { name: 'Retry evidence' }));
    await waitFor(() => expect(within(panel).queryByRole('button', { name: 'Retry evidence' })).not.toBeInTheDocument());
    expect(panel).toHaveAttribute('open');
  });
});
