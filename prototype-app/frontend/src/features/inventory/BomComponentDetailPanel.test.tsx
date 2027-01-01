import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, type ApplicationRiskSummary, type BomComponentDetail, type BomComponentSummaryItem } from '../../api/client';
import type { Finding } from '../findings/types';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { packageIntelligence } from '../package-intelligence/api';
import { renderWithProviders } from '../../test/test-utils';
import { BomComponentDetailPanel } from './BomComponentDetailPanel';

const SEED = {
  componentId: 'comp-1',
  packageName: 'left-pad',
  version: '1.0.0',
  purl: 'pkg:npm/left-pad@1.0.0',
  ecosystem: 'npm',
  license: 'MIT',
  assetId: 'asset-1',
  assetName: 'kanra-mobile',
  bomTypes: ['SBOM'],
  bomEvidenceState: 'SUPPORTED',
  isEol: false,
  eolDate: null,
  criticalCveCount: 1,
  highCveCount: 0,
  mediumCveCount: 0,
  lowCveCount: 0,
  totalCveCount: 1,
  correlationState: 'APPLICABLE',
  riskLevel: 'HIGH',
  findingCount: 0,
  criticalFindingCount: 0,
  highFindingCount: 0,
} as BomComponentSummaryItem;

const DETAIL = {
  ...SEED,
  packageGroup: null,
  scope: null,
  normalizedName: null,
  eolSlug: null,
  eolCycle: null,
  eolSupportEndDate: null,
  supportPhase: null,
  eolCheckedAt: null,
  ingestedAt: '2026-08-01T00:00:00Z',
  lastObservedAt: '2026-08-01T00:00:00Z',
  assetIdentifier: 'kanra-mobile',
  assetType: 'APPLICATION',
  cves: [{
    cveId: 'cve-1', externalId: 'CVE-2026-0001', severity: 'CRITICAL', title: 'Prototype pollution',
    applicabilityState: 'APPLICABLE', epssScore: 0.1, cvssScore: 9.8,
  }],
  eolReleases: [],
} as BomComponentDetail;

const APP = {
  assetId: 'asset-1', assetName: 'kanra-mobile', assetIdentifier: 'kanra-mobile', businessCriticality: 'HIGH',
  bomTypes: ['SBOM'], totalComponents: 1, vulnerableComponents: 1, eolComponents: 0, criticalCveCount: 1,
  highCveCount: 0, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 1, riskScore: 80, riskLevel: 'HIGH',
  lastIngestedAt: null,
} as unknown as ApplicationRiskSummary;

describe('BomComponentDetailPanel', () => {
  beforeEach(() => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([SEED]);
    vi.spyOn(api, 'getBomComponentFindings').mockResolvedValue([]);
    vi.spyOn(api, 'previewComponentFindings').mockImplementation(async scope => ({ packageName: 'left-pad', findingCount: scope.applicationIds.length, exposureCount: 3, applications: scope.applicationIds.map(id => ({ applicationId: id, applicationName: id === 'asset-2' ? 'billing' : 'kanra-mobile', observedVersions: ['1.0.0', '2.0.0'], affectedVersions: ['1.0.0', '2.0.0'], cves: ['CVE-2026-0001'], exposureCount: 2, existingFindingId: null, skippedReason: null })) }));
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  function familyFixture() {
    const second: BomComponentDetail = { ...DETAIL, componentId: 'comp-2', version: '2.0.0', purl: 'pkg:npm/left-pad@2.0.0',
      cves: [{ ...DETAIL.cves[0], applicabilityState: 'NOT_APPLICABLE' }, { ...DETAIL.cves[0], cveId: 'cve-2', externalId: 'CVE-2026-0002', applicabilityState: 'APPLICABLE' }] };
    const third: BomComponentDetail = { ...second, componentId: 'comp-3', assetId: 'asset-2', assetName: 'billing',
      cves: [{ ...DETAIL.cves[0], applicabilityState: 'APPLICABLE' }, { ...second.cves[1], applicabilityState: 'UNKNOWN' }] };
    const unrelated = { ...SEED, componentId: 'unrelated', purl: 'pkg:npm/%40other/left-pad@1.0.0' };
    vi.mocked(api.listBomComponentSummaries).mockResolvedValue([DETAIL, { ...second, packageLifecycle: { signals: ['DEPRECATED'], deprecationMessage: 'Use other' } }, third, unrelated]);
    const records = [DETAIL, second, third];
    vi.spyOn(api, 'getBomComponentDetail').mockImplementation(async id => records.find(item => item.componentId === id)!);
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([APP, { ...APP, assetId: 'asset-2', assetName: 'billing' }]);
    return { second, third, records };
  }

  it('combines package versions and preserves application and applicability rows', async () => {
    familyFixture();
    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);
    const details = await screen.findByRole('region', { name: 'Component details' });
    expect(within(details).getByText('1.0.0, 2.0.0')).toBeInTheDocument();
    expect(within(details).getByText('Deprecated')).toBeInTheDocument();
    expect(within(details).getByText(/Deprecated by its maintainer: Use other/)).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Version filter' })).toHaveValue('');
    expect(api.getBomComponentDetail).not.toHaveBeenCalledWith('unrelated');
    fireEvent.click(screen.getByRole('button', { name: 'Applications (2)' }));
    expect(screen.getByRole('checkbox', { name: 'Select kanra-mobile 1.0.0' })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'Select kanra-mobile 2.0.0' })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'Select billing 2.0.0' })).toBeInTheDocument();
    expect(within(screen.getByRole('checkbox', { name: 'Select kanra-mobile 2.0.0' }).closest('tr')!).getByText('Deprecated')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Vulnerabilities (2)' }));
    expect(screen.getAllByRole('link', { name: 'CVE-2026-0001' })).toHaveLength(3);
    const ruledOut = screen.getByText('NOT APPLICABLE').closest('tr')!;
    expect(within(ruledOut).getByText('2.0.0')).toBeInTheDocument();
    expect(within(ruledOut).getByText('kanra-mobile')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'Version filter' }), { target: { value: '1.0.0' } });
    expect(screen.getByRole('button', { name: 'Applications (1)' })).toBeInTheDocument();
    expect(screen.queryByText('NOT APPLICABLE')).not.toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: 'CVE-2026-0001' })).toHaveLength(1);
    fireEvent.change(screen.getByRole('combobox', { name: 'Version filter' }), { target: { value: '' } });
    expect(screen.getAllByRole('link', { name: 'CVE-2026-0001' })).toHaveLength(3);

  });

  it('creates one grouped request per selected application scope, including all versions', async () => {
    familyFixture();
    const create = vi.spyOn(api, 'createComponentFindings').mockResolvedValue({ createdCount: 2, updatedCount: 0, reopenedCount: 0, findingIds: ['f1','f2'], skippedApplications: [] });
    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Applications (2)' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all application versions' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create Findings for 2 apps' }));
    const dialog = screen.getByRole('dialog', { name: 'Create Findings' });
    const submit = await within(dialog).findByRole('button', { name: 'Create / update findings (2)' });
    await waitFor(() => expect(submit).toBeEnabled());
    fireEvent.click(submit);
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create).toHaveBeenCalledWith(expect.objectContaining({ componentId: 'comp-1', applicationIds: ['asset-1','asset-2'], componentIds: ['comp-1','comp-2','comp-3'] }));
    expect(create.mock.calls[0][0]).not.toHaveProperty('componentApplicabilityDecisions');
  });

  it('previews only checked visible versions and skips an app without CVEs', async () => {
    familyFixture();
    vi.mocked(api.previewComponentFindings).mockResolvedValue({ packageName: 'left-pad', findingCount: 1, exposureCount: 2, applications: [
      { applicationId: 'asset-1', applicationName: 'kanra-mobile', observedVersions: ['2.0.0'], affectedVersions: ['2.0.0'], cves: ['CVE-2026-0002'], exposureCount: 1, existingFindingId: null, skippedReason: null },
      { applicationId: 'asset-2', applicationName: 'billing', observedVersions: ['2.0.0'], affectedVersions: [], cves: [], exposureCount: 0, existingFindingId: null, skippedReason: 'No applicable vulnerability exposures' },
    ] });
    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Applications (2)' }));
    fireEvent.change(screen.getByRole('combobox', { name: 'Version filter' }), { target: { value: '2.0.0' } });
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all application versions' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create Findings for 2 apps' }));
    const dialog=screen.getByRole('dialog', { name: 'Create Findings' });
    expect(await within(dialog).findByText('2.0.0')).toBeInTheDocument();
    expect(within(dialog).queryByText('1.0.0, 2.0.0')).not.toBeInTheDocument();
    expect(api.previewComponentFindings).toHaveBeenCalledWith(expect.objectContaining({ componentIds: ['comp-2','comp-3'] }));
    expect(within(dialog).getByText('Skipped — No applicable vulnerability exposures')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Create / update findings (1)' })).toBeEnabled();
  });

  it('sends exactly one checked version to preview and creation with all versions visible', async () => {
    familyFixture();
    vi.mocked(api.previewComponentFindings).mockResolvedValue({ packageName: 'left-pad', findingCount: 1, exposureCount: 1, applications: [
      { applicationId:'asset-1', applicationName:'kanra-mobile', observedVersions:['2.0.0'], affectedVersions:['2.0.0'], cves:['CVE-2026-0002'], exposureCount:1, existingFindingId:null, skippedReason:null },
    ] });
    const create=vi.spyOn(api,'createComponentFindings').mockResolvedValue({createdCount:1,updatedCount:0,reopenedCount:0,findingIds:['f1'],skippedApplications:[]});
    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);
    fireEvent.click(await screen.findByRole('button',{name:'Applications (2)'}));
    fireEvent.click(screen.getByRole('checkbox',{name:'Select kanra-mobile 2.0.0'}));
    fireEvent.click(screen.getByRole('button',{name:'Create Findings for 1 app'}));
    const dialog=screen.getByRole('dialog',{name:'Create Findings'});
    const submit=await within(dialog).findByRole('button',{name:'Create / update findings (1)'});
    await waitFor(() => expect(submit).toBeEnabled());
    expect(within(dialog).getByText('2.0.0')).toBeInTheDocument();
    expect(within(dialog).queryByText('1.0.0')).not.toBeInTheDocument();
    expect(api.previewComponentFindings).toHaveBeenCalledWith({componentId:'comp-2',applicationIds:['asset-1'],componentIds:['comp-2']});
    fireEvent.click(submit);
    await waitFor(() => expect(create).toHaveBeenCalledWith(expect.objectContaining({componentIds:['comp-2'],applicationIds:['asset-1']})));
  });

  it('loads all enrichment records and keeps exact version selection inside evaluation controls', async () => {
    familyFixture();
    const enrichment = vi.spyOn(packageIntelligence, 'read').mockResolvedValue([]);
    const evaluate = vi.spyOn(api, 'startBomEvaluationScope').mockResolvedValue([]);
    const explanations = vi.spyOn(api, 'getBomCorrelationExplanations').mockResolvedValue([]);
    renderWithProviders(<ActorContextState.Provider value={{ tenantId: 'tenant-one', roles: ['SECURITY_ANALYST'] } as ActorContext}><BomComponentDetailPanel componentId="comp-1" seed={SEED} initialVersion="2.0.0" onClose={() => {}} /></ActorContextState.Provider>);
    await screen.findByRole('region', { name: 'Component details' });
    expect(screen.queryByRole('combobox', { name: 'Version evidence' })).not.toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Version filter' })).toHaveValue('');
    await waitFor(() => expect(enrichment).toHaveBeenCalledWith('components', 'comp-3'));
    expect(enrichment).toHaveBeenCalledWith('components', 'comp-1');
    expect(enrichment).toHaveBeenCalledWith('components', 'comp-2');
    const panel = screen.getByText('Evaluate this component').closest('details')!;
    panel.open = true; fireEvent(panel, new Event('toggle'));
    const selector = within(panel).getByRole('combobox', { name: 'Evaluation version' });
    expect(selector).toHaveValue('comp-2');
    fireEvent.change(selector, { target: { value: 'comp-3' } });
    fireEvent.click(within(panel).getByRole('button', { name: 'Evaluate selected component' }));
    await waitFor(() => expect(evaluate).toHaveBeenCalledWith({ scope: 'COMPONENT', targetId: 'comp-3', mode: 'ALL' }));
    const matching = within(panel).getByText('Why did this component match?').closest('details')!;
    matching.open = true; fireEvent(matching, new Event('toggle'));
    await waitFor(() => expect(explanations).toHaveBeenCalledWith('comp-3'));
    expect(explanations).not.toHaveBeenCalledWith('comp-1');
    expect(screen.getByRole('button', { name: 'Applications (2)' })).toBeInTheDocument();
  });

  it('deduplicates finding IDs across versions without dropping their component or version mapping', async () => {
    familyFixture();
    const first = { id: 'finding-one', displayId: 'F-1', componentId: 'comp-1', packageVersion: '1.0.0', assetName: 'kanra-mobile', severity: 'HIGH', status: 'OPEN', source: 'CVE-2026-0001', riskScore: 7, firstObservedAt: '2026-12-01T00:00:00Z' } as Finding;
    const second = { ...first, id: 'finding-two', displayId: 'F-2', componentId: 'comp-3', assetName: 'billing', packageVersion: '2.0.0' };
    vi.mocked(api.getBomComponentFindings).mockImplementation(async id => id === 'comp-3' ? [second] : [first]);
    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Findings (2)' }));
    const row = (await screen.findByRole('link', { name: 'F-2' })).closest('tr')!;
    expect(within(row).getByText('2.0.0')).toBeInTheDocument();
    expect(within(row).getByText('billing')).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: 'F-1' })).toHaveLength(1);
    expect(api.getBomComponentFindings).toHaveBeenCalledWith('comp-1');
    expect(api.getBomComponentFindings).toHaveBeenCalledWith('comp-2');
    expect(api.getBomComponentFindings).toHaveBeenCalledWith('comp-3');
  });

  it('keeps attention and remediation aggregated when the evaluation target changes', async () => {
    familyFixture();
    vi.spyOn(packageIntelligence, 'read').mockResolvedValue([]);
    renderWithProviders(<ActorContextState.Provider value={{ tenantId: 'tenant-one', roles: ['SECURITY_ANALYST'] } as ActorContext}><BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} /></ActorContextState.Provider>);
    await screen.findByRole('region', { name: 'Component details' });
    const attention = screen.getByRole('region', { name: 'Needs Attention' });
    const remediation = screen.getByRole('region', { name: 'Remediation recommendation' });
    const affected = () => within(attention).getByRole('button', { name: 'Review applicable vulnerabilities' }).closest('.cvd2-wf-card')!;
    expect(within(affected() as HTMLElement).getByText('2 distinct applicable vulnerabilities.')).toBeInTheDocument();
    expect(within(remediation).queryByText(/Affected versions:/)).not.toBeInTheDocument();
    const evaluation = screen.getByText('Evaluate this component').closest('details')!;
    evaluation.open = true; fireEvent(evaluation, new Event('toggle'));
    fireEvent.change(within(evaluation).getByRole('combobox', { name: 'Evaluation version' }), { target: { value: 'comp-3' } });
    const updated = screen.getByRole('region', { name: 'Needs Attention' });
    expect(within(updated).getByText('2 distinct applicable vulnerabilities.')).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'Remediation recommendation' })).queryByText(/Affected versions:/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'Version filter' }), { target: { value: '1.0.0' } });
    expect(within(screen.getByRole('region', { name: 'Needs Attention' })).getByText('1 distinct applicable vulnerability.')).toBeInTheDocument();

  });

  it('shows one dependency declarations table and scopes its rows with the top version filter', async () => {
    familyFixture();
    vi.spyOn(packageIntelligence, 'read').mockImplementation(async (_kind, id) => [{ componentId: id, purl: null, state: 'PUBLISHED', reason: '', snapshotId: id, checkedAt: null,
      evidence: { requirementRows: [{ name: 'child', requirement: id === 'comp-1' ? '^1.0' : '^2.0', scope: 'runtime' }] } }]);
    renderWithProviders(<ActorContextState.Provider value={{ tenantId: 'tenant-one', roles: ['SECURITY_ANALYST'] } as ActorContext}><BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} /></ActorContextState.Provider>);
    await screen.findByRole('region', { name: 'Component details' });
    const additional = screen.getByText('Additional details').closest('details')!;
    additional.open = true; fireEvent(additional, new Event('toggle'));
    const title = await within(additional).findByText('Dependency declarations');
    const declarations = title.closest('.cvd2-wf-card') as HTMLElement;
    expect(within(additional).getAllByText('Dependency declarations')).toHaveLength(1);
    expect(within(declarations).getAllByRole('row')).toHaveLength(3);
    expect(within(declarations).queryByText(/^Versions:/)).not.toBeInTheDocument();
    const evidence = within(additional).getByText('Evidence records').closest('.cvd2-wf-card') as HTMLElement;
    expect(within(evidence).getAllByRole('row')).toHaveLength(4);
    expect(within(additional).queryByText(/^Versions:/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'Version filter' }), { target: { value: '1.0.0' } });
    const filtered = within(additional).getByText('Dependency declarations').closest('.cvd2-wf-card') as HTMLElement;
    expect(within(filtered).getAllByRole('row')).toHaveLength(2);
    expect(within(filtered).getByRole('cell', { name: '^1.0' })).toBeInTheDocument();
    expect(within(filtered).queryByRole('cell', { name: '^2.0' })).not.toBeInTheDocument();
    const filteredEvidence = within(additional).getByText('Evidence records').closest('.cvd2-wf-card') as HTMLElement;
    expect(within(filteredEvidence).getAllByRole('row')).toHaveLength(2);
    expect(within(filteredEvidence).getByRole('cell', { name: 'comp-1' })).toBeInTheDocument();
    expect(within(filteredEvidence).queryByRole('cell', { name: 'comp-2' })).not.toBeInTheDocument();
  });

  it('does not offer partial aggregate actions when one version detail fails to load', async () => {
    const { second } = familyFixture();
    vi.mocked(api.getBomComponentDetail).mockImplementation(async id => { if (id === second.componentId) throw new Error('missing'); return DETAIL; });
    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to load component details.');
    expect(screen.queryByRole('button', { name: /^Applications/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Create Findings/ })).not.toBeInTheDocument();
  });

  it('places details beside standalone attention and remediation widgets without a duplicate EOL tab', async () => {
    vi.spyOn(api, 'getBomComponentDetail').mockResolvedValue(DETAIL);
    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);
    const details = await screen.findByRole('region', { name: 'Component details' });
    const layout = details.closest('.bom-security-overview-grid');
    expect(layout).not.toBeNull();
    expect(screen.getByRole('region', { name: 'Dependency graph' }).closest('.bom-security-details')).toBe(details.closest('.bom-security-details'));
    expect(within(layout as HTMLElement).getByRole('heading', { name: 'Needs Attention' })).toBeInTheDocument();
    expect(within(layout as HTMLElement).getByRole('heading', { name: 'Remediation recommendation' })).toBeInTheDocument();
    expect(screen.queryByText('Package intelligence')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /EOL Lifecycle/ })).not.toBeInTheDocument();
    expect(screen.queryByText('EOL & Lifecycle')).not.toBeInTheDocument();
    expect(within(details).queryByRole('table')).not.toBeInTheDocument();
    expect(within(details).getByText('Versions')).toBeInTheDocument();
    expect(screen.queryByText('Lifecycle release history')).not.toBeInTheDocument();
    expect(screen.getByText('Additional details').closest('details')).not.toHaveAttribute('open');
    fireEvent.click(screen.getByRole('button', { name: /^Vulnerabilities/ }));
    expect(screen.queryByRole('heading', { name: 'Needs Attention' })).not.toBeInTheDocument();
  });

  it('loads findings for the selected component ID rather than similarly named packages', async () => {
    vi.spyOn(api, 'getBomComponentDetail').mockResolvedValue(DETAIL);
    const load = vi.spyOn(api, 'getBomComponentFindings').mockResolvedValue([]);
    const broadSearch = vi.spyOn(api, 'listFindings');
    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);
    fireEvent.click(await screen.findByRole('button', { name: /^Findings/ }));
    expect(await screen.findByText(/No open findings for/)).toBeInTheDocument();
    expect(load).toHaveBeenCalledWith('comp-1');
    expect(broadSearch).not.toHaveBeenCalled();
  });

  it('offers retry when component details fail and links CVEs to their detail', async () => {
    const load = vi.spyOn(api, 'getBomComponentDetail').mockRejectedValueOnce(new Error('boom')).mockResolvedValue(DETAIL);

    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);

    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to load component details.');
    fireEvent.click(screen.getByRole('button', { name: 'Retry component details' }));
    fireEvent.click(await screen.findByRole('button', { name: /^Vulnerabilities/ }));
    expect(screen.getByRole('link', { name: 'CVE-2026-0001' })).toHaveAttribute('href', '/vuln-repo/org-cves/CVE-2026-0001');
    expect(load).toHaveBeenCalledTimes(2);
  });

  it('creates findings from a named dialog that keeps input on failure and reports the result', async () => {
    vi.spyOn(api, 'getBomComponentDetail').mockResolvedValue(DETAIL);
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([APP]);
    const create = vi.spyOn(api, 'createComponentFindings')
      .mockRejectedValueOnce(new Error('Finding creation failed'))
      .mockResolvedValue({ createdCount: 1, updatedCount: 0, reopenedCount: 0, findingIds: ['f1'], skippedApplications: [] });

    renderWithProviders(<BomComponentDetailPanel componentId="comp-1" seed={SEED} onClose={() => {}} />);

    fireEvent.click(await screen.findByRole('button', { name: /^Applications/ }));
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select kanra-mobile' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create Findings for 1 app' }));

    const dialog = await screen.findByRole('dialog', { name: 'Create Findings' });
    fireEvent.change(within(dialog).getByLabelText('Finding title'), { target: { value: 'Patch left-pad' } });
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Create / update findings (1)' })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create / update findings (1)' }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Finding creation failed');
    expect(within(dialog).getByLabelText('Finding title')).toHaveValue('Patch left-pad');

    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Create / update findings (1)' })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create / update findings (1)' }));
    expect(await screen.findByText('1 created, 0 updated, 0 reopened.')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(create).toHaveBeenCalledTimes(2);
  });
});
