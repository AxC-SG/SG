import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, type BomComponentSummaryItem } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { BomComponents } from './BomComponents';

function buildComponent(overrides: Partial<BomComponentSummaryItem> = {}): BomComponentSummaryItem {
  return {
    componentId: 'comp-1',
    packageName: 'left-pad',
    version: '1.0.0',
    purl: `pkg:npm/${overrides.packageName ?? 'left-pad'}@${overrides.version ?? '1.0.0'}`,
    ecosystem: 'npm',
    license: 'MIT',
    assetId: 'asset-1',
    assetName: 'kanra-mobile',
    bomTypes: ['SBOM'],
    bomEvidenceState: 'SUPPORTED',
    isEol: false,
    eolDate: null,
    criticalCveCount: 0,
    highCveCount: 0,
    mediumCveCount: 0,
    lowCveCount: 0,
    totalCveCount: 0,
    correlationState: 'UNCHECKED',
    riskLevel: 'NONE',
    findingCount: 0,
    criticalFindingCount: 0,
    highFindingCount: 0,
    ...overrides,
  };
}

const renderList = () => renderWithProviders(<BomComponents />, { route: '/?tab=components' });
const openTab = (name: 'Reports' | 'Components') => fireEvent.click(screen.getByRole('tab', { name }));

describe('BomComponents', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('counts and drills into expired certificates without including current or undated certificates', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'expired', packageName: 'expired-tls', ecosystem: 'crypto', bomTypes: ['CBOM'], expiredCertificate: true }),
      buildComponent({ componentId: 'current', packageName: 'current-tls', ecosystem: 'crypto', bomTypes: ['CBOM'], expiredCertificate: false }),
      buildComponent({ componentId: 'unknown', packageName: 'undated-tls', ecosystem: 'crypto', bomTypes: ['CBOM'] }),
    ]);
    renderList();
    const label = await screen.findByText('Expired Certificates', { exact: true });
    expect(label.parentElement).toHaveTextContent('1');
    fireEvent.click(label);
    expect(screen.getByRole('button', { name: 'expired-tls' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'current-tls' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'undated-tls' })).not.toBeInTheDocument();
    fireEvent.click(label);
    expect(screen.getByRole('button', { name: 'current-tls' })).toBeInTheDocument();
  });

  it('counts shared components in every BOM type while keeping the mapped total unique', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'shared', packageName: 'shared-package', bomTypes: ['AI_BOM', 'SBOM'] }),
      buildComponent({ componentId: 'crypto', packageName: 'crypto-package', ecosystem: 'crypto', bomTypes: ['CBOM'] }),
    ]);
    renderWithProviders(<BomComponents />);
    const heading = await screen.findByRole('heading', { name: 'BOM types' });
    const distribution = heading.closest('.panel')! as HTMLElement;
    expect(within(distribution).getByText(/one can be in several/)).toBeInTheDocument();
    for (const type of ['SBOM', 'AI BOM', 'CBOM']) {
      expect(within(distribution).getByRole('button', { name: `BOM types, ${type}: 1 component in 1 application` })).toHaveTextContent('50%');
    }
    fireEvent.click(within(distribution).getByRole('button', { name: /^BOM types, SBOM:/ }));
    expect(within(screen.getByRole('table')).getByRole('button', { name: 'shared-package' })).toBeInTheDocument();
    expect(within(screen.getByRole('table')).queryByRole('button', { name: 'crypto-package' })).not.toBeInTheDocument();
  });

  it('simplifies scorecards and applies combined correlation, BOM evidence and lifecycle column filters', async () => {
    vi.spyOn(api,'listBomComponentSummaries').mockResolvedValue([
      buildComponent({componentId:'one',packageName:'selected-package',correlationState:'NO_MATCH',bomEvidenceState:'SUPPORTED',isEol:true,eolDate:'2025-01-01'}),
      buildComponent({componentId:'two',packageName:'ruled-out-package',correlationState:'NOT_APPLICABLE',bomEvidenceState:'CONFLICTING',isEol:false,eolDate:'2028-01-01'}),
      buildComponent({componentId:'three',packageName:'pending-package',correlationState:'NOT_EVALUATED',bomEvidenceState:null,isEol:false,eolDate:null}),
    ]);
    renderList();
    await screen.findByRole('button',{name:'selected-package'});
    expect(screen.getByText('Inventory Components',{exact:true})).toBeInTheDocument();
    for (const text of ['BOM-mapped Components','AI/ML Libraries','Crypto Libraries','Show package intelligence']) expect(screen.queryByText(text,{exact:true})).not.toBeInTheDocument();
    expect(screen.getByPlaceholderText('Filter component name…')).toHaveStyle({flex:'0 1 280px'});
    fireEvent.click(screen.getByLabelText('Filter Correlation'));
    const correlation=await screen.findByRole('group',{name:'Correlation filter options'});
    fireEvent.click(within(correlation).getByRole('checkbox',{name:'No match'}));
    expect(screen.queryByRole('button',{name:'pending-package'})).not.toBeInTheDocument();
    expect(screen.getByRole('button',{name:'ruled-out-package'})).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Filter BOM Evidence'));
    const evidence=await screen.findByRole('group',{name:'BOM Evidence filter options'});
    fireEvent.click(within(evidence).getByRole('checkbox',{name:'Supported'}));
    expect(screen.queryByRole('button',{name:'ruled-out-package'})).not.toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Filter Lifecycle'));
    const eol=await screen.findByRole('group',{name:'Lifecycle filter options'});
    fireEvent.click(within(eol).getByRole('checkbox',{name:'EOL'}));
    expect(screen.getByRole('button',{name:'selected-package'})).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button',{name:'Clear filters'}));
    expect(screen.getByRole('button',{name:'pending-package'})).toBeInTheDocument();
    expect(screen.getByRole('button',{name:'ruled-out-package'})).toBeInTheDocument();
  });

  it('labels supported, unmatched and cryptographic components by lifecycle status', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'a', packageName: 'supported-undated', eolStatus: 'SUPPORTED', eolDate: null }),
      buildComponent({ componentId: 'b', packageName: 'supported-dated', eolStatus: 'SUPPORTED', eolDate: '2028-01-01' }),
      buildComponent({ componentId: 'c', packageName: 'unmatched', eolStatus: 'UNKNOWN' }),
      buildComponent({ componentId: 'd', packageName: 'mixed', version: '1.0.0', eolStatus: 'SUPPORTED' }),
      buildComponent({ componentId: 'e', packageName: 'mixed', version: '2.0.0', eolStatus: 'UNKNOWN' }),
      buildComponent({ componentId: 'f', packageName: 'aes-key', ecosystem: 'crypto', bomTypes: ['CBOM'], eolStatus: 'NOT_APPLICABLE' }),
    ]);
    renderList();
    const row = async (name: string) => within((await screen.findByRole('button', { name })).closest('tr')!);
    expect((await row('supported-undated')).getByText('Not EOL')).toBeInTheDocument();
    expect((await row('supported-dated')).getByText('Not EOL')).toBeInTheDocument();
    expect((await row('unmatched')).queryByText('Not EOL')).not.toBeInTheDocument();
    expect((await row('mixed')).queryByText('Not EOL')).not.toBeInTheDocument();
    expect((await row('aes-key')).getByText('Not applicable')).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Filter Lifecycle'));
    fireEvent.click(within(await screen.findByRole('group', { name: 'Lifecycle filter options' })).getByRole('checkbox', { name: 'Not applicable' }));
    expect(screen.getByRole('button', { name: 'aes-key' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'supported-dated' })).not.toBeInTheDocument();
  });

  it('shows package signals apart from official EOL data, and filters by what the column shows', async () => {
    const signals = (list: NonNullable<BomComponentSummaryItem['packageLifecycle']>['signals'], extra = {}) => ({ eolStatus: 'UNKNOWN' as const, packageLifecycle: { signals: list, checkedAt: '2026-12-25', ...extra } });
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'a', packageName: 'ended', isEol: true, eolStatus: 'EOL', eolDate: '2024-01-01' }),
      buildComponent({ componentId: 'b', packageName: 'mixed', version: '1.0.0', ...signals(['DEPRECATED', 'OUTDATED'], { deprecationMessage: '<b>Use other</b>', latestVersion: '2.0.0' }) }),
      buildComponent({ componentId: 'c', packageName: 'mixed', version: '2.0.0', eolStatus: 'SUPPORTED' }),
      buildComponent({ componentId: 'd', packageName: 'behind', ...signals(['OUTDATED'], { latestVersion: '2.0.0' }) }),
      buildComponent({ componentId: 'e', packageName: 'looked-up', ...signals([]) }),
    ]);
    renderList();
    const row = (name: string) => within(screen.getByRole('button', { name }).closest('tr')!);
    await screen.findByRole('button', { name: 'ended' });
    expect(row('ended').getByText('EOL')).not.toHaveClass('lifecycle-signal');
    expect(row('ended').getByText('2024-01-01')).toBeInTheDocument();
    const pill = row('mixed').getByText('Deprecated');
    expect(pill).toHaveClass('lifecycle-signal');
    for (const text of ['1.0.0: Deprecated', '<b>Use other</b>', '2.0.0: Not EOL']) expect(pill.title).toContain(text);
    expect(row('looked-up').getByText('Unknown')).toBeInTheDocument();
    expect(within(screen.getByRole('group', { name: 'Lifecycle' })).getByRole('button', { name: /1 EOL/ })).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText('Filter Lifecycle'));
    const menu = within(await screen.findByRole('group', { name: 'Lifecycle filter options' }));
    expect(menu.getAllByRole('checkbox')).toHaveLength(8);
    fireEvent.click(menu.getByRole('checkbox', { name: 'Not EOL' }));
    expect(row('mixed').getByText('Not EOL')).toBeInTheDocument();
    expect(row('mixed').queryByText('Deprecated')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'behind' })).not.toBeInTheDocument();
  });

  it('labels completed no-match checks separately from unevaluated and inconclusive components', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'a', packageName: 'evaluated-empty', correlationState: 'NO_MATCH' }),
      buildComponent({ componentId: 'b', packageName: 'not-evaluated', correlationState: 'NOT_EVALUATED' }),
      buildComponent({ componentId: 'c', packageName: 'inconclusive', correlationState: 'UNKNOWN' }),
      buildComponent({ componentId: 'd', packageName: 'ruled-out', correlationState: 'NOT_APPLICABLE' }),
    ]);
    renderList();
    expect(await screen.findAllByText('No match')).toHaveLength(2);
    expect(screen.queryByText('NOT APPLICABLE')).not.toBeInTheDocument();
    expect(screen.getByTitle('Matched advisories were evaluated as not applicable. See evaluation details.')).toHaveTextContent('No match');
    expect(screen.getByText('Not evaluated')).toBeInTheDocument();
    expect(screen.getByText('UNKNOWN')).toBeInTheDocument();
    expect(screen.queryByText('UNCHECKED')).not.toBeInTheDocument();
  });

  it('counts and filters the Lifecycle card by the same values as the column', async () => {
    const signal = (name: string, value: 'DEPRECATED' | 'ARCHIVED' | 'OUTDATED' | 'NO_RECENT_RELEASE', version = '1.0.0') => buildComponent({ componentId: `${name}-${version}`, packageName: name, version, eolStatus: 'UNKNOWN', packageLifecycle: { signals: [value] } });
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'a', packageName: 'ended', isEol: true, eolStatus: 'EOL', packageLifecycle: { signals: ['DEPRECATED'] } }),
      signal('old', 'DEPRECATED'), signal('old', 'DEPRECATED', '1.1.0'), signal('old', 'OUTDATED', '2.0.0'), signal('quiet', 'NO_RECENT_RELEASE'),
    ]);
    renderList();
    await screen.findByRole('button', { name: 'ended' });
    const card = within(screen.getByRole('group', { name: 'Lifecycle' }));
    // Every row counts once, by the value it shows, so the deprecated EOL row is only in EOL.
    expect(card.getAllByRole('button').map(button => button.textContent)).toEqual(['Lifecycle1 EOLpast end-of-life', 'Deprecated 2', 'Archived 0', 'Outdated 1', 'No recent release 1']);

    fireEvent.change(screen.getByLabelText('Ecosystem filter'), { target: { value: 'npm' } });
    const deprecated = card.getByRole('button', { name: 'Deprecated 2' });
    fireEvent.click(deprecated);
    expect(deprecated).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByLabelText('Ecosystem filter')).toHaveValue('');
    expect(screen.getByText(/of 1 components · 2 inventory rows/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'ended' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Filter Lifecycle'));
    const menu = within(await screen.findByRole('group', { name: 'Lifecycle filter options' }));
    expect(menu.getByRole('checkbox', { name: 'Deprecated' })).toBeChecked();
    fireEvent.click(menu.getByRole('checkbox', { name: 'EOL' }));
    expect(card.getByRole('button', { name: /1 EOL/ })).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(deprecated);
    expect(menu.getByRole('checkbox', { name: 'Deprecated' })).not.toBeChecked();
    expect(screen.getByRole('button', { name: 'ended' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(card.queryAllByRole('button', { pressed: true })).toHaveLength(0);
    expect(screen.getByRole('button', { name: 'quiet' })).toBeInTheDocument();
  });

  it('opens on official EOL when a link asks for it', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'a', packageName: 'ended', isEol: true, eolStatus: 'EOL' }), buildComponent({ componentId: 'b', packageName: 'current' }),
    ]);
    renderWithProviders(<BomComponents applicationId="asset-1" initialFilter="eol" />);
    expect(await screen.findByRole('button', { name: 'ended' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'current' })).not.toBeInTheDocument();
    expect(within(screen.getByRole('group', { name: 'Lifecycle' })).getByRole('button', { name: /1 EOL/ })).toHaveAttribute('aria-pressed', 'true');
  });

  it('regression: a widget card click clears a stale ecosystem facet filter instead of being silently intersected with it', async () => {
    // Regression coverage: clicking a top KPI card only set `widgetFilter`, leaving
    // `ecosystemFilter` (set independently via the Ecosystems report) active. Once an
    // ecosystem facet was selected, every subsequent widget-card click got silently AND-ed with
    // it, so the table never changed and the cards appeared unresponsive ("not opening the list").
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'comp-1', packageName: 'left-pad', ecosystem: 'npm', bomTypes: ['SBOM'] }),
      buildComponent({ componentId: 'comp-2', packageName: 'gpt-4.1-mini', ecosystem: 'generic', bomTypes: ['AI_BOM'] }),
    ]);

    renderList();
    await screen.findByText('left-pad');

    // Select the GENERIC ecosystem facet — narrows the table to the one generic/AI_BOM row.
    // (Text content is lowercase "generic"; uppercase display is CSS text-transform only.
    // Scope to the Ecosystems report since "generic" also appears as a table cell pill.)
    openTab('Reports');
    const ecosystemPanel = (await screen.findByText('Ecosystems')).closest('.panel') as HTMLElement;
    fireEvent.click(within(ecosystemPanel).getByText('generic'));
    await waitFor(() => {
      expect(screen.queryByText('left-pad')).not.toBeInTheDocument();
      expect(screen.getByText('gpt-4.1-mini')).toBeInTheDocument();
    });

    // Clicking "Inventory Components" must clear the stale ecosystem facet and show everything.
    const inventoryLabel = await screen.findByText('Inventory Components');
    fireEvent.click(inventoryLabel.closest('.panel') as HTMLElement);
    await waitFor(() => {
      expect(screen.getByText('left-pad')).toBeInTheDocument();
      expect(screen.getByText('gpt-4.1-mini')).toBeInTheDocument();
    });
  });

  it('a license bar clears stale widget filters and selects matching components', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'comp-1', packageName: 'left-pad', totalCveCount: 2, criticalCveCount: 1 }),
      buildComponent({ componentId: 'comp-2', packageName: 'right-pad' }),
    ]);

    renderList();
    await screen.findByText('left-pad');

    const vulnerableCard = (await screen.findByText('Vulnerable')).closest('.panel') as HTMLElement;
    fireEvent.click(vulnerableCard);
    await waitFor(() => {
      expect(screen.queryByText('right-pad')).not.toBeInTheDocument();
    });

    openTab('Reports');
    fireEvent.click(screen.getByRole('button', { name: 'Licenses, MIT: 2 components in 1 application' }));
    expect(screen.getByRole('tab', { name: 'Components' })).toHaveAttribute('aria-selected', 'true');

    await waitFor(() => {
      expect(screen.getByText('left-pad')).toBeInTheDocument();
      expect(screen.getByText('right-pad')).toBeInTheDocument();
    });
  });

  it('filters by exact license, includes undeclared components, and clears the selection', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'mit-1', packageName: 'mit-first', license: 'MIT' }),
      buildComponent({ componentId: 'mit-2', packageName: 'mit-second', license: ' MIT ' }),
      buildComponent({ componentId: 'apache', packageName: 'apache-only', license: 'Apache-2.0' }),
      buildComponent({ componentId: 'unknown', packageName: 'unknown-license', license: null }),
    ]);
    renderWithProviders(<BomComponents />);
    const mit = await screen.findByRole('button', { name: 'Licenses, MIT: 2 components in 1 application' });
    expect(screen.getByRole('button', { name: 'Licenses, Apache-2.0: 1 component in 1 application' })).toBeInTheDocument();
    fireEvent.click(mit);
    expect(screen.getByText('mit-first')).toBeInTheDocument();
    expect(screen.queryByText('apache-only')).not.toBeInTheDocument();
    expect(screen.queryByText('unknown-license')).not.toBeInTheDocument();
    openTab('Reports');
    fireEvent.click(screen.getByRole('button', { name: 'Licenses, Not declared: 1 component in 1 application' }));
    expect(screen.getByText('unknown-license')).toBeInTheDocument();
    expect(screen.queryByText('mit-first')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByText('mit-first')).toBeInTheDocument();
    expect(screen.getByText('apache-only')).toBeInTheDocument();
  });

  it('keeps every report in the first tab and the list with its navigation in the second', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([buildComponent()]);
    const reports = vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue({ generatedAt: '2026-12-30T00:00:00Z', components: [], applications: [] });
    renderWithProviders(<BomComponents />);
    const panel = await screen.findByRole('tabpanel', { name: 'Reports' });
    for (const name of ['Licenses', 'Ecosystems', 'BOM types', 'Quantum risk']) {
      expect(await within(panel).findByRole('region', { name })).toBeInTheDocument();
    }
    expect(reports).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('Inventory Components')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'left-pad' })).not.toBeInTheDocument();

    openTab('Components');
    expect(screen.getByRole('tabpanel', { name: 'Components' })).toBeInTheDocument();
    expect(screen.getByText('Inventory Components')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'left-pad' })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Licenses' })).not.toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'BOM reports' })).not.toBeInTheDocument();
  });

  it('opens the list on exactly the components a report row counts, including those without an ecosystem', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'a', packageName: 'npm-package' }),
      buildComponent({ componentId: 'b', packageName: 'no-ecosystem', ecosystem: null }),
    ]);
    renderList();
    fireEvent.change(await screen.findByPlaceholderText('Filter component name…'), { target: { value: 'npm-package' } });
    openTab('Reports');
    fireEvent.click(screen.getByRole('button', { name: 'Ecosystems, other: 1 component in 1 application' }));
    expect(screen.getByRole('button', { name: 'no-ecosystem' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'npm-package' })).not.toBeInTheDocument();
    expect(screen.getByLabelText('Ecosystem filter')).toHaveValue('other');
  });

  it('opens exactly the components behind a cryptography report row, and clears back to the full list', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'rsa', packageName: 'RSA-2048', ecosystem: 'crypto', purl: null, bomTypes: ['CBOM'] }),
      buildComponent({ componentId: 'mlkem', packageName: 'ML-KEM-768', ecosystem: 'crypto', purl: null, bomTypes: ['CBOM'] }),
    ]);
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue({ generatedAt: '2026-12-30T00:00:00Z', applications: [], components: [
      { id: 'rsa', application_id: 'asset-1', application: 'kanra-mobile', name: 'RSA-2048', asset_type: 'ALGORITHM', quantum_class: 'QUANTUM_VULNERABLE' },
      { id: 'mlkem', application_id: 'asset-1', application: 'kanra-mobile', name: 'ML-KEM-768', asset_type: 'ALGORITHM', quantum_class: 'PQC' },
    ] });
    renderWithProviders(<BomComponents />);
    fireEvent.click(await screen.findByRole('button', { name: 'Quantum risk, Quantum-vulnerable: 1 component in 1 application' }));
    expect(screen.getByRole('tab', { name: 'Components' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('button', { name: 'RSA-2048' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'ML-KEM-768' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Quantum risk: Quantum-vulnerable ×' }));
    expect(screen.getByRole('button', { name: 'ML-KEM-768' })).toBeInTheDocument();
  });

  it('opens the list first inside an application and still offers its reports', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([buildComponent()]);
    renderWithProviders(<BomComponents applicationId="asset-1" />);
    expect(await screen.findByRole('button', { name: 'left-pad' })).toBeInTheDocument();
    openTab('Reports');
    expect(screen.getByRole('region', { name: 'Licenses' })).toBeInTheDocument();
  });

  it('renders the Findings column as critical/high/other severity chips', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({
        componentId: 'comp-1',
        packageName: 'left-pad',
        findingCount: 4,
        criticalFindingCount: 1,
        highFindingCount: 2,
      }),
    ]);

    renderList();
    const row = (await screen.findByText('left-pad')).closest('tr') as HTMLElement;

    // other = findingCount(4) - critical(1) - high(2) = 1
    expect(within(row).getByTitle('Critical')).toHaveTextContent('1');
    expect(within(row).getByTitle('High')).toHaveTextContent('2');
    expect(within(row).getByTitle('Medium / Low')).toHaveTextContent('1');
  });

  it('still allows the Vulnerable card to filter the table', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'comp-1', packageName: 'left-pad', totalCveCount: 0 }),
      buildComponent({ componentId: 'comp-2', packageName: 'right-pad', totalCveCount: 2, criticalCveCount: 1 }),
    ]);

    renderList();

    await screen.findByText('left-pad');

    const vulnerableLabel = await screen.findByText('Vulnerable');
    const vulnerableCard = vulnerableLabel.closest('.panel') as HTMLElement;
    fireEvent.click(vulnerableCard);

    await waitFor(() => {
      expect(screen.queryByText('left-pad')).not.toBeInTheDocument();
      expect(screen.getByText('right-pad')).toBeInTheDocument();
    });
  });

  it('keeps CBOM cryptographic assets accessible without a separate Crypto Libraries scorecard', async () => {
    const detail = vi.spyOn(api, 'getBomComponentDetail');
    const cbomDetail = vi.spyOn(api, 'getCbomComponentDetail').mockResolvedValue({
      component: {
        id: 'crypto-1', name: 'AES-GCM', assetType: 'ALGORITHM', primitive: 'ae', keySize: 256, curve: null, protocolVersion: null,
        storageLocation: 'kms', notAfter: null, riskScore: 1.5, assetId: 'a-1', assetName: 'checkout', environment: 'production',
        sourceBomId: 'bom-1', sourceDocument: 'checkout.cdx.json', openFindings: 1, highestSeverity: 'MEDIUM', evidenceState: 'SUPPORTED',
      },
      properties: { bomRef: 'crypto/algorithm/aes-256-gcm', componentFingerprint: 'fp-1', parameterSetIdentifier: '256', active: true,
        createdAt: '2026-11-01T00:00:00Z', updatedAt: '2026-11-02T00:00:00Z' },
      provenance: { bomId: 'bom-1', documentName: 'checkout.cdx.json', serialNumber: 'urn:uuid:1', checksumSha256: 'abc', sourceType: 'API',
        sourceMethod: 'PUSH', sourceLabel: null, bomStatus: 'ACTIVE', ingestedAt: '2026-11-01T00:00:00Z', assessmentRunId: 'run-1',
        rulePackage: 'scoutgrid-baseline@1.0.0', rulePackageDigest: 'sha256:x', evaluatorVersion: '1.0', assessedAt: '2026-11-01T00:01:00Z' },
      claims: [{ claimPath: '/cryptoProperties/0/primitive', assuranceLevel: 'DECLARED', evidenceState: 'SUPPORTED', explanation: 'Primitive is declared.' }],
      findings: [{ id: 'f-1', ruleId: 'CBOM-QUANTUM-VULNERABLE', ruleVersion: '1', severity: 'MEDIUM', riskClass: 'QUANTUM_VULNERABLE',
        title: 'Quantum-vulnerable algorithm', detail: 'Plan migration.', evidence: null, recommendation: 'Adopt ML-KEM.', status: 'OPEN',
        evidenceState: 'SUPPORTED', firstSeenAt: null, lastSeenAt: '2026-11-02T00:00:00Z',
        canonical: { id: 'cf-1', displayId: 'F-7', status: 'OPEN', assigneeName: null, dueAt: null, suppressedUntil: null } }],
      relationships: [{ direction: 'INBOUND', relationshipType: 'USES_ALGORITHM', otherType: 'COMPONENT', otherId: 'c-2', otherName: 'Credential key', evidenceKind: 'DECLARED' }],
    });
    vi.spyOn(api, 'getCbomBlastRadius').mockResolvedValue({ componentId: 'crypto-1', graph: { nodes: [], edges: [], truncated: false, depth: 3 },
      applications: [], affectedComponents: 1, openFindings: 0, openFindingsBySeverity: {} });
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'crypto-1', packageName: 'AES-GCM', version: null, purl: null, ecosystem: 'crypto', bomTypes: ['CBOM'], bomEvidenceState: null, correlationState: 'UNCHECKED' }),
      buildComponent({ componentId: 'comp-1', packageName: 'left-pad' }),
    ]);

    renderList();
    const cell = await screen.findByText('AES-GCM');
    expect(screen.queryByText('Crypto Libraries')).not.toBeInTheDocument();

    fireEvent.click(cell);
    expect(detail).not.toHaveBeenCalled();
    expect(await screen.findByRole('heading', { name: 'AES-GCM' })).toBeInTheDocument();
    expect(cbomDetail).toHaveBeenCalledWith('crypto-1');
    expect(screen.getByText('crypto/algorithm/aes-256-gcm', { selector: '.mono.cbom-wrap' })).toBeInTheDocument();
    expect(screen.getByText('256 bits')).toBeInTheDocument();
    expect(screen.getByText('kms')).toBeInTheDocument();
    expect(screen.getByText('checkout.cdx.json')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Findings (1)' }));
    expect(screen.getByRole('tab', { name: 'Findings (1)' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Quantum-vulnerable algorithm')).toBeInTheDocument();
    expect(screen.getByText('Adopt ML-KEM.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'F-7' })).toHaveAttribute('href', '/findings/cf-1');

    fireEvent.click(screen.getByRole('tab', { name: 'Evidence & claims (1)' }));
    expect(screen.getByText('scoutgrid-baseline@1.0.0')).toBeInTheDocument();
    expect(screen.getByText('Assurance: Declared')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Relationships (1)' }));
    expect(screen.getByRole('link', { name: 'Credential key' }))
      .toHaveAttribute('href', '/inventory/bom-components/cbom/c-2?returnTo=%2F%3Ftab%3Dcomponents');

    fireEvent.click(screen.getByRole('button', { name: '← Back to BOM Components' }));
    expect(await screen.findByText('left-pad')).toBeInTheDocument();
  });

  it('loads a complete grid snapshot once instead of recomputing each 2000-row batch', async () => {
    const rows = Array.from({ length: 2001 }, (_, i) => buildComponent({
      componentId: `snapshot-${i}`, packageName: `snapshot-${String(i).padStart(4, '0')}`,
    }));
    const summary = vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue(rows);
    const pages = vi.spyOn(api, 'listBomComponents');
    renderList();
    expect(await screen.findByText(/Showing 1–100 of 2001 components/)).toBeInTheDocument();
    expect(summary).toHaveBeenCalledTimes(1);
    expect(pages).not.toHaveBeenCalled();
    fireEvent.change(screen.getByPlaceholderText('Filter component name…'), { target: { value: 'snapshot-2000' } });
    expect(await screen.findByText('snapshot-2000')).toBeInTheDocument();
    expect(summary).toHaveBeenCalledTimes(1);
  });

  it('reports a failed component load with retry', async () => {
    const list = vi.spyOn(api, 'listBomComponentSummaries')
      .mockRejectedValueOnce(new Error('boom'))
      .mockResolvedValue([buildComponent()]);

    renderList();

    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to load BOM components.');
    fireEvent.click(screen.getByRole('button', { name: 'Retry BOM components' }));
    expect(await screen.findByText('left-pad')).toBeInTheDocument();
    expect(list).toHaveBeenCalledTimes(2);
  });

  it('regression: changing a toolbar filter returns to the first page instead of leaving an empty out-of-range page', async () => {
    // 101 rows span two pages (PAGE_SIZE 100). Moving to page 2 and then narrowing with the search
    // box used to keep page 2, so a one-row result rendered an empty table.
    const rows = Array.from({ length: 101 }, (_, i) =>
      buildComponent({ componentId: `comp-${i}`, packageName: i === 0 ? 'needle' : `pkg-${String(i).padStart(3, '0')}` }));
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue(rows);

    renderList();
    await screen.findByText('needle');

    fireEvent.click(screen.getByRole('button', { name: /Next/ }));
    await screen.findByText('Page 2 of 2');

    fireEvent.change(screen.getByPlaceholderText('Filter component name…'), { target: { value: 'needle' } });

    expect(await screen.findByText('needle')).toBeInTheDocument();
    expect(screen.getByText(/Showing 1–1 of 1 components/)).toBeInTheDocument();
  });

  it('opens scoped application and dependency lists from counts and filters them independently', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'parent-a', assetId: 'app-a', assetName: 'Checkout', directDependencyKeys: ['pkg:npm/child@2.0.0'] }),
      buildComponent({ componentId: 'parent-b', assetId: 'app-b', assetName: 'Billing', directDependencyKeys: ['pkg:npm/child@2.0.0'] }),
      buildComponent({ componentId: 'child-a', assetId: 'app-a', packageName: 'child', version: '2.0.0', purl: 'pkg:npm/child@2.0.0', directDependencyKeys: [] }),
      buildComponent({ componentId: 'unrelated', assetId: 'app-c', assetName: 'Unrelated', packageName: 'other', directDependencyKeys: [] }),
    ]);
    renderList();
    fireEvent.click(await screen.findByRole('button', { name: 'Show 2 applications for left-pad' }));
    let list = screen.getByRole('region', { name: 'Applications for left-pad' });
    const parentRow = screen.getByRole('button', { name: 'Show 2 applications for left-pad' }).closest('tr');
    expect(list.closest('tr')?.previousElementSibling).toBe(parentRow);
    expect(list.closest('td')).toHaveAttribute('colspan', '13');
    expect(within(list).getByText('Checkout')).toBeInTheDocument();
    expect(within(list).getByText('Billing')).toBeInTheDocument();
    expect(within(list).queryByText('Unrelated')).not.toBeInTheDocument();
    fireEvent.change(within(list).getByRole('textbox'), { target: { value: 'billing' } });
    expect(within(list).queryByText('Checkout')).not.toBeInTheDocument();
    expect(within(list).getByText('Showing 1 of 2 applications')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show 1 dependencies for left-pad' }));
    list = screen.getByRole('region', { name: 'Dependencies for left-pad' });
    expect(list.closest('tr')?.previousElementSibling).toBe(parentRow);
    expect(within(list).getByRole('textbox')).toHaveValue('');
    expect(within(list).getAllByRole('button', { name: 'child' })).toHaveLength(1);
    expect(within(list).queryByText('other')).not.toBeInTheDocument();
    fireEvent.change(within(list).getByRole('textbox'), { target: { value: 'missing' } });
    expect(within(list).getByText('No results match this filter.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show 0 dependencies for child' }));
    list = screen.getByRole('region', { name: 'Dependencies for child' });
    expect(list.closest('tr')?.previousElementSibling).toBe(screen.getByRole('button', { name: 'Show 0 dependencies for child' }).closest('tr'));
    expect(screen.queryByRole('region', { name: 'Dependencies for left-pad' })).not.toBeInTheDocument();
    expect(within(list).getByText('No direct dependencies declared in active BOMs.')).toBeInTheDocument();
    fireEvent.click(within(list).getByRole('button', { name: 'Close list' }));
    expect(screen.queryByRole('region', { name: 'Dependencies for child' })).not.toBeInTheDocument();
  });

  it('counts and lists every relationship of a CBOM row, as its Relationships tab does', async () => {
    const crypto = { version: null, purl: null, ecosystem: 'crypto', bomTypes: ['CBOM'], assetId: 'app-a', directDependencyKeys: [] };
    const inbound = { direction: 'INBOUND', evidenceKind: 'DECLARED' };
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ ...crypto, componentId: 'rsa', packageName: 'RSA', cryptoRelationships: [
        { ...inbound, relationshipType: 'APPLICATION_USES', otherType: 'ASSET', otherId: 'app-a', otherName: 'Checkout' },
        { ...inbound, relationshipType: 'DEPENDS_ON', otherType: 'COMPONENT', otherId: 'key', otherName: 'signing-key' },
        { ...inbound, relationshipType: 'USES_ALGORITHM', otherType: 'COMPONENT', otherId: 'key', otherName: 'signing-key' },
      ] }),
      buildComponent({ ...crypto, componentId: 'key', packageName: 'signing-key', cryptoRelationships: [] }),
      buildComponent({ ...crypto, componentId: 'old-server', packageName: 'AES' }),
    ]);
    renderList();
    fireEvent.click(await screen.findByRole('button', { name: 'Show 3 dependencies for RSA' }));
    let list = screen.getByRole('region', { name: 'Dependencies for RSA' });
    expect(within(list).getByText('Showing 3 of 3 relationships')).toBeInTheDocument();
    expect(within(list).getByRole('button', { name: 'Checkout' })).toBeInTheDocument();
    expect(within(list).getAllByRole('button', { name: 'signing-key' })).toHaveLength(2);
    fireEvent.change(within(list).getByRole('textbox'), { target: { value: 'uses algorithm' } });
    expect(within(list).getByText('Showing 1 of 3 relationships')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show 0 dependencies for signing-key' }));
    list = screen.getByRole('region', { name: 'Dependencies for signing-key' });
    expect(within(list).getByText('This asset declares no relationships.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /dependencies for AES/ })).not.toBeInTheDocument();
  });

  it('opens the exact dependency component and preserves its inline list and search on return', async () => {
    const child = buildComponent({ componentId: 'child-exact', packageName: 'child', version: '2.0.0', purl: 'pkg:npm/child@2.0.0', directDependencyKeys: [] });
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ directDependencyKeys: ['pkg:npm/child@2.0.0', 'pkg:npm/other@1.0.0'] }), child,
      buildComponent({ componentId: 'other', packageName: 'other', purl: 'pkg:npm/other@1.0.0', directDependencyKeys: [] }),
    ]);
    const detail = vi.spyOn(api, 'getBomComponentDetail').mockResolvedValue({
      ...child, packageGroup: null, scope: null, normalizedName: null, eolSlug: null, eolCycle: null,
      eolSupportEndDate: null, supportPhase: null, eolCheckedAt: null,
      ingestedAt: '2026-12-01T00:00:00Z', lastObservedAt: '2026-12-01T00:00:00Z',
      assetIdentifier: 'dependency-exact-app', assetType: 'APPLICATION', cves: [], eolReleases: [],
    });
    vi.spyOn(api, 'getBomComponentFindings').mockResolvedValue([]);
    renderList();
    fireEvent.click(await screen.findByRole('button', { name: 'Show 2 dependencies for left-pad' }));
    let list = screen.getByRole('region', { name: 'Dependencies for left-pad' });
    fireEvent.change(within(list).getByRole('textbox'), { target: { value: 'child' } });
    fireEvent.click(within(list).getByRole('button', { name: 'child' }));
    await waitFor(() => expect(detail).toHaveBeenCalledWith('child-exact'));
    expect(screen.queryByRole('region', { name: 'Dependencies for left-pad' })).not.toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: '← Back to dependency list' }));
    list = screen.getByRole('region', { name: 'Dependencies for left-pad' });
    expect(within(list).getByRole('textbox')).toHaveValue('child');
    expect(within(list).getByRole('button', { name: 'child' })).toBeInTheDocument();
    expect(within(list).queryByRole('button', { name: 'other' })).not.toBeInTheDocument();
    expect(within(list).getByText('Showing 1 of 2 direct dependencies')).toBeInTheDocument();
    expect(list.closest('tr')?.previousElementSibling).toBe(screen.getByRole('button', { name: 'Show 2 dependencies for left-pad' }).closest('tr'));
  });

  it('opens the selected application details and returns to the filtered inline list', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'parent-a', assetId: 'app-a', assetName: 'Checkout' }),
      buildComponent({ componentId: 'parent-b', assetId: 'app-b', assetName: 'Billing' }),
    ]);
    const application = {
      assetId: 'app-b', assetName: 'Billing', assetIdentifier: 'application:billing-exact', businessCriticality: 'HIGH',
      bomTypes: ['SBOM'], totalComponents: 1, vulnerableComponents: 0, eolComponents: 0,
      criticalCveCount: 0, highCveCount: 0, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 0,
      riskScore: 0, riskLevel: 'NONE', lastIngestedAt: null, findingCount: 0,
    };
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([application]);
    vi.spyOn(api, 'getApplicationCves').mockResolvedValue([]);
    renderList();
    fireEvent.click(await screen.findByRole('button', { name: 'Show 2 applications for left-pad' }));
    let list = screen.getByRole('region', { name: 'Applications for left-pad' });
    fireEvent.change(within(list).getByRole('textbox'), { target: { value: 'Billing' } });
    fireEvent.click(within(list).getByRole('button', { name: 'Billing' }));
    expect(await screen.findByRole('heading', { name: 'Billing' })).toBeInTheDocument();
    expect(screen.getAllByText('application:billing-exact')).toHaveLength(2);
    expect(api.getApplicationCves).toHaveBeenCalledWith('app-b');
    fireEvent.click(screen.getByRole('button', { name: '← Back' }));
    list = screen.getByRole('region', { name: 'Applications for left-pad' });
    expect(within(list).getByRole('textbox')).toHaveValue('Billing');
    expect(within(list).getByRole('button', { name: 'Billing' })).toBeInTheDocument();
    expect(within(list).queryByRole('button', { name: 'Checkout' })).not.toBeInTheDocument();
  });

  it('keeps the list open with an error when the selected application is unavailable', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([buildComponent()]);
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([]);
    renderList();
    fireEvent.click(await screen.findByRole('button', { name: 'Show 1 applications for left-pad' }));
    const list = screen.getByRole('region', { name: 'Applications for left-pad' });
    fireEvent.click(within(list).getByRole('button', { name: 'kanra-mobile' }));
    expect(await within(list).findByRole('alert')).toHaveTextContent('Application details are unavailable.');
    expect(within(list).getByRole('button', { name: 'kanra-mobile' })).toBeEnabled();
  });

  it('groups package versions and counts distinct applications and direct dependencies', async () => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue([
      buildComponent({ componentId: 'comp-1', assetId: 'asset-1', assetName: 'kanra-mobile', directDependencyKeys: ['dep-a', 'dep-b'] }),
      buildComponent({ componentId: 'comp-2', assetId: 'asset-2', assetName: 'billing-api', version: '2.0.0', purl: 'pkg:npm/left-pad@2.0.0', directDependencyKeys: ['dep-b', 'dep-c'] }),
      buildComponent({ componentId: 'comp-4', assetId: 'asset-2', assetName: 'billing-api', directDependencyKeys: ['dep-b'] }),
      buildComponent({ componentId: 'comp-3', assetId: 'asset-3', assetName: 'solo-app', packageName: 'right-pad', version: '2.0.0' }),
    ]);

    renderList();
    const rows = await screen.findAllByText('left-pad');
    expect(screen.getByText(/Showing 1–2 of 2 components · 4 inventory rows/)).toBeInTheDocument();
    const first = rows[0].closest('tr') as HTMLElement;
    expect(rows).toHaveLength(1);
    expect(within(first).getByTitle('kanra-mobile, billing-api')).toHaveTextContent('2');
    expect(within(first).getByTitle('Distinct direct dependencies declared in active BOMs')).toHaveTextContent('3');
    expect(within(first).getByRole('button', { name: '1.0.0' })).toBeInTheDocument();
    expect(within(first).getByRole('button', { name: '2.0.0' })).toBeInTheDocument();

    const solo = (await screen.findByText('right-pad')).closest('tr') as HTMLElement;
    expect(within(solo).getByTitle('solo-app')).toHaveTextContent('1');
    expect(within(solo).queryByText(/other application/)).not.toBeInTheDocument();
  });
});
