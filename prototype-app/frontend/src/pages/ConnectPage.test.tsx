import React from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useLocation, useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import { intelligenceApi } from '../features/intelligence/api';
import { fixIntelligenceApi } from '../features/fix-intelligence/api';
import { ActorContextState } from '../features/auth/context';
import type { ActorContext } from '../features/auth/types';
import type { IdentitySource } from '../features/ownership/types';
import { renderWithProviders } from '../test/test-utils';
import { ConnectPage } from './ConnectPage';

const TENANT_ADMIN: ActorContext = {
  creator: false,
  principal: 'tenant.admin@example.test',
  userId: 'tenant-admin',
  tenantId: 'tenant-1',
  tenantName: 'Customer One',
  roles: ['TENANT_ADMIN']
};

function NavigationProbe() {
  const location = useLocation();
  const navigate = useNavigate();
  return <>
    <output aria-label="Current path">{location.pathname}</output>
    <output aria-label="Current search">{location.search}</output>
    <button onClick={() => navigate('?connectSource=tanium-patch&keep=1')}>Open retired bookmark</button>
  </>;
}

function RoutedConnectPage() {
  const location = useLocation();
  const navigate = useNavigate();
  return <ConnectPage
    initialView={location.pathname.endsWith('/run-history') ? 'run-history' : 'sources'}
    onViewChange={(view) => navigate(`/connect/${view}`, { replace: true })}
  />;
}

function renderConnectPage(actor: ActorContext, route = '/connect/sources') {
  return renderWithProviders(
    <ActorContextState.Provider value={actor}>
      <RoutedConnectPage />
      <NavigationProbe />
    </ActorContextState.Provider>,
    { route }
  );
}

describe('ConnectPage', () => {
  beforeEach(() => {
    vi.spyOn(intelligenceApi, 'tenantStatus').mockResolvedValue({ tenant_id: 'tenant-1', status: 'COMPLETED', required_revision: 1, completed_revision: 1, completed_generation: 1, last_completed_at: null, last_error: null });
    vi.spyOn(api, 'getServiceNowCmdbConfig').mockResolvedValue({ configured: false } as Awaited<ReturnType<typeof api.getServiceNowCmdbConfig>>);
    vi.spyOn(api, 'getSccmCmdbConfig').mockResolvedValue({ configured: false } as Awaited<ReturnType<typeof api.getSccmCmdbConfig>>);
    vi.spyOn(api, 'getAwsDiscoveryConfig').mockResolvedValue({ configured: false } as Awaited<ReturnType<typeof api.getAwsDiscoveryConfig>>);
    vi.spyOn(api, 'getAzureDiscoveryConfig').mockResolvedValue({ configured: false } as Awaited<ReturnType<typeof api.getAzureDiscoveryConfig>>);
    vi.spyOn(api, 'getJiraTicketingConfig').mockResolvedValue({ configured: false } as Awaited<ReturnType<typeof api.getJiraTicketingConfig>>);
    vi.spyOn(api, 'getGcpDiscoveryConfig').mockResolvedValue({ configured: false } as Awaited<ReturnType<typeof api.getGcpDiscoveryConfig>>);
    vi.spyOn(api, 'getTicketingProviderStatus').mockResolvedValue({ activeProvider: null, activeProviderName: null, configuredProviders: [], overridden: [] });
    vi.spyOn(api, 'listVulnerabilitySourceFilterConfigs').mockResolvedValue([]);
    vi.spyOn(fixIntelligenceApi, 'getPatchConnector').mockResolvedValue({ configured: false } as Awaited<ReturnType<typeof fixIntelligenceApi.getPatchConnector>>);
    vi.spyOn(api, 'getVulnIntelSourcesSummary').mockResolvedValue({ sources: {} } as Awaited<ReturnType<typeof api.getVulnIntelSourcesSummary>>);
    vi.spyOn(api, 'listIdentitySources').mockResolvedValue([]);
  });

  const oktaSource = (overrides: Partial<IdentitySource> = {}): IdentitySource => ({
    id: 'okta-1', kind: 'OKTA', displayName: 'Acme Okta', instanceUrl: null, authType: null, hasCredentials: true, filters: {},
    config: { orgUrl: 'https://acme.okta.com', authMode: 'API_TOKEN', groupIds: [] }, schedule: 'PT24H', state: 'ENABLED',
    health: 'HEALTHY', lastSuccessAt: null, lastError: null, version: 1, ...overrides
  });

  it('offers Okta in an Identity & Directory section and adds an Okta source with either a private key or an API token', async () => {
    const create = vi.spyOn(api, 'createIdentitySource').mockResolvedValue(oktaSource({ state: 'DISABLED' }));
    renderConnectPage(TENANT_ADMIN);

    expect(screen.getByRole('heading', { name: 'Identity & Directory' })).toBeInTheDocument();
    const card = screen.getByRole('button', { name: /^Okta/ });
    expect(await within(card).findByText('Not configured')).toBeInTheDocument();
    fireEvent.click(card);
    await waitFor(() => expect(screen.getByLabelText('Current search')).toHaveTextContent('connectSource=okta-directory'));
    expect(await screen.findByText('No Okta sources yet')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Add source' }));
    const form = await screen.findByRole('dialog', { name: 'Add Okta source' });
    // Okta is the only kind managed here, so there is no type picker.
    expect(within(form).queryByLabelText('Source type')).not.toBeInTheDocument();
    fireEvent.change(within(form).getByLabelText('Name'), { target: { value: 'Acme Okta' } });
    fireEvent.change(within(form).getByLabelText('Org URL'), { target: { value: 'https://acme.okta.com' } });
    fireEvent.change(within(form).getByLabelText('Client ID'), { target: { value: '0oa1' } });
    const pem = within(form).getByLabelText('Private key (PEM)');
    expect(pem).toHaveAttribute('type', 'password');
    fireEvent.change(pem, { target: { value: '-----BEGIN PRIVATE KEY----- AAAA -----END PRIVATE KEY-----' } });
    fireEvent.change(within(form).getByLabelText('Authentication'), { target: { value: 'API_TOKEN' } });
    expect(within(form).queryByLabelText('Private key (PEM)')).not.toBeInTheDocument();
    const token = within(form).getByLabelText('API token');
    expect(token).toHaveAttribute('type', 'password');
    expect(token).toHaveValue('');
    fireEvent.change(token, { target: { value: 'okta-t0ken' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Add source' }));

    await waitFor(() => expect(create).toHaveBeenCalledWith({
      kind: 'OKTA', displayName: 'Acme Okta', orgUrl: 'https://acme.okta.com', clientId: null, privateKeyPem: null, apiToken: 'okta-t0ken',
      groupIds: [], schedule: 'PT24H'
    }));
    expect(await screen.findByText('Source Acme Okta saved.')).toBeInTheDocument();
  });

  it('shows ServiceNow, Entra ID and Okta directory cards, each with its own sources\' status', async () => {
    vi.spyOn(api, 'listIdentitySources').mockResolvedValue([
      oktaSource({ id: 'sn-1', kind: 'SERVICENOW', displayName: 'Acme ServiceNow', state: 'PAUSED' }),
      oktaSource({ id: 'entra-1', kind: 'ENTRA', displayName: 'Contoso Entra', state: 'ERROR', health: 'FAILING' })
    ]);
    renderConnectPage(TENANT_ADMIN);

    const section = screen.getByRole('heading', { name: 'Identity & Directory' }).closest('.connect-source-section') as HTMLElement;
    const cards = within(section).getAllByRole('button').map((card) => card.querySelector('.connect-source-name')?.textContent);
    expect(cards).toEqual(['ServiceNow Directory', 'Microsoft Entra ID', 'Okta']);
    expect(await within(within(section).getByRole('button', { name: /^ServiceNow Directory/ })).findByText('Paused')).toBeInTheDocument();
    expect(within(within(section).getByRole('button', { name: /^Microsoft Entra ID/ })).getByText(/^Last sync failed/)).toBeInTheDocument();
    expect(within(within(section).getByRole('button', { name: /^Okta/ })).getByText('Not configured')).toBeInTheDocument();
  });

  it.each([
    ['entra-directory', 'Add Microsoft Entra ID source', 'Contoso Entra'],
    ['servicenow-directory', 'Add ServiceNow source', 'Acme ServiceNow']
  ])('opens the %s connector with only its own sources and adds that kind', async (id, dialog, listed) => {
    vi.spyOn(api, 'listIdentitySources').mockResolvedValue([
      oktaSource(),
      oktaSource({ id: 'sn-1', kind: 'SERVICENOW', displayName: 'Acme ServiceNow', instanceUrl: 'https://acme.service-now.com', config: undefined }),
      oktaSource({ id: 'entra-1', kind: 'ENTRA', displayName: 'Contoso Entra', config: { directoryTenantId: 'contoso.com' } })
    ]);
    renderConnectPage(TENANT_ADMIN, `/connect/sources?connectSource=${id}`);

    expect(await screen.findByText(listed)).toBeInTheDocument();
    expect(screen.getAllByText(/^(Acme Okta|Acme ServiceNow|Contoso Entra)$/)).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Add source' }));
    const form = await screen.findByRole('dialog', { name: dialog });
    expect(within(form).queryByLabelText('Source type')).not.toBeInTheDocument();
  });

  it('lists only Okta sources in the Okta connector', async () => {
    vi.spyOn(api, 'listIdentitySources').mockResolvedValue([
      oktaSource(),
      oktaSource({ id: 'sn-1', kind: 'SERVICENOW', displayName: 'Acme ServiceNow', instanceUrl: 'https://acme.service-now.com', config: undefined })
    ]);
    renderConnectPage(TENANT_ADMIN, '/connect/sources?connectSource=okta-directory');

    expect(await screen.findByText('Acme Okta')).toBeInTheDocument();
    expect(screen.getByText(/Okta · https:\/\/acme.okta.com/)).toBeInTheDocument();
    expect(screen.queryByText('Acme ServiceNow')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sync now' })).toBeInTheDocument();
  });

  it.each([
    [[oktaSource({ lastSuccessAt: new Date(Date.now() - 5 * 60_000).toISOString() })], /^Last sync · /],
    [[oktaSource({ state: 'ERROR', health: 'FAILING', lastError: 'invalid token' })], /^Last sync failed/],
    [[oktaSource()], /^Enabled — first sync pending$/],
    [[oktaSource({ state: 'PAUSED' })], /^Paused$/],
    [[oktaSource({ state: 'DISABLED' })], /^Configured but disabled$/]
  ])('names the Okta card status from its sources (%#)', async (sources, status) => {
    vi.spyOn(api, 'listIdentitySources').mockResolvedValue(sources);
    renderConnectPage(TENANT_ADMIN);
    const card = screen.getByRole('button', { name: /^Okta/ });
    expect(await within(card).findByText(status)).toHaveClass('connect-source-status');
  });

  it('reports an unreadable Okta status as unavailable rather than not configured', async () => {
    vi.spyOn(api, 'listIdentitySources').mockRejectedValue(new Error('boom'));
    renderConnectPage(TENANT_ADMIN);
    const card = screen.getByRole('button', { name: /^Okta/ });
    expect(await within(card).findByText(/^Status unavailable/)).toBeInTheDocument();
  });

  it('hides the Identity & Directory section from roles that cannot view identity sources', async () => {
    const list = vi.spyOn(api, 'listIdentitySources');
    renderConnectPage({ ...TENANT_ADMIN, roles: ['SECURITY_ANALYST'] });
    expect(screen.getByRole('heading', { name: 'Inventory' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Identity & Directory' })).not.toBeInTheDocument();
    for (const name of [/^ServiceNow Directory/, /^Microsoft Entra ID/, /^Okta/]) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
    }
    expect(list).not.toHaveBeenCalled();
  });

  it.each([{ roles: ['TENANT_ADMIN'] }, { roles: ['TENANT_ADMIN', 'PLATFORM_OWNER'] }])('shows the patch management connectors for roles $roles alongside inventory, BOM and static AI cards', async ({ roles }) => {
    renderConnectPage({ ...TENANT_ADMIN, roles, entitlements: { 'ai.security': true } });
    expect(screen.getByRole('heading', { name: 'Patch Management' })).toBeInTheDocument();
    for (const name of ['SCCM / MECM Patches', 'Microsoft Intune', 'HCL BigFix', 'Tanium Cloud']) {
      expect(screen.getByText(name).closest('button')).not.toBeNull();
    }
    // The SCCM/MECM inventory card plus the SCCM patch card, which reuses its connection.
    expect(screen.getAllByRole('button', { name: /SCCM\/MECM/ })).toHaveLength(2);
    for (const name of ['GitHub', 'ServiceNow', 'SCCM/MECM', 'AWS', 'Azure', 'SBOM API Endpoint', 'BOM Management', 'AWS Bedrock', 'Azure AI', 'Copilot Studio']) {
      expect(screen.getAllByText(name).some((element) => element.closest('button') != null)).toBe(true);
    }
    const intelligence = screen.getByRole('button', { name: 'Vulnerability Intelligence' });
    fireEvent.click(intelligence);
    expect(intelligence).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(intelligence);
    expect(intelligence).toHaveAttribute('aria-expanded', 'true');
    // The source list renders only after its query resolves; wait so the test never ends mid-load.
    expect(await screen.findByRole('switch', { name: 'NVD source' })).toHaveAttribute('aria-checked', 'true');
    expect(screen.getAllByRole('switch', { name: / source$/ })).toHaveLength(11);
    // OSV (package advisories and malicious packages) is a tenant-controllable source like GHSA.
    expect(screen.getByRole('switch', { name: 'OSV source' })).toBeInTheDocument();
    // The processing status comes from a second query that can resolve after the list.
    expect(await screen.findByText('Processing: COMPLETED · revision 1/1 · release Awaiting first publication')).toHaveAttribute('role', 'status');
  });

  it.each(['sccm-patch', 'bigfix-patch', 'tanium-patch'])('rejects the retired %s mock bookmark before mounting credential inputs', async (id) => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    const fetch = vi.spyOn(globalThis, 'fetch');
    const { container } = renderConnectPage(TENANT_ADMIN, `/connect/sources?connectSource=${id}&keep=1`);
    expect(screen.getByRole('heading', { name: 'Inventory' })).toBeInTheDocument();
    expect(container.querySelector('input[type="password"]')).toBeNull();
    expect(screen.queryByText(/Patch Connector/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Test Connection|Save Configuration/ })).not.toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('Current search')).toHaveTextContent(/^\?keep=1$/));
    expect(log).not.toHaveBeenCalled();
    expect(fetch).not.toHaveBeenCalled();
  });

  it('rejects a retired bookmark during navigation from a retained connector', async () => {
    renderConnectPage(TENANT_ADMIN, '/connect/sources?connectSource=sccm-cmdb');
    expect(await screen.findByText(/approved by your platform operator/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Open retired bookmark' }));
    expect(await screen.findByRole('heading', { name: 'Inventory' })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('Current search')).toHaveTextContent(/^\?keep=1$/));
    expect(screen.queryByRole('button', { name: /Test Connection|Save Configuration/ })).not.toBeInTheDocument();
  });

  it('opens a retained status card and closes it with Escape without dropping other query parameters', async () => {
    renderConnectPage(TENANT_ADMIN, '/connect/sources?keep=1');
    fireEvent.click(screen.getByText('SCCM/MECM').closest('button')!);
    expect(await screen.findByText(/approved by your platform operator/)).toBeInTheDocument();
    expect(screen.getByLabelText('Current search')).toHaveTextContent('connectSource=sccm-cmdb');
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(await screen.findByRole('heading', { name: 'Inventory' })).toBeInTheDocument();
    expect(screen.getByLabelText('Current search')).toHaveTextContent(/^\?keep=1$/);
  });

  it('navigates to Run History from a selected retained connector without restoring its old path', async () => {
    vi.spyOn(api, 'listSyncRuns').mockResolvedValue([]);
    vi.spyOn(api, 'listIngestionJobs').mockResolvedValue({ items: [], totalItems: 0, totalPages: 0, page: 0, size: 100 });
    renderConnectPage(TENANT_ADMIN, '/connect/sources?connectSource=sccm-cmdb');
    expect(await screen.findByText(/approved by your platform operator/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Run History' }));
    await waitFor(() => expect(screen.getByLabelText('Current path')).toHaveTextContent('/connect/run-history'));
    expect(screen.getByLabelText('Current search')).toBeEmptyDOMElement();
    fireEvent.click(screen.getByRole('button', { name: 'Sources' }));
    expect(await screen.findByRole('heading', { name: 'Inventory' })).toBeInTheDocument();
    expect(screen.getByLabelText('Current path')).toHaveTextContent('/connect/sources');
  });

  it('retains generic Azure read-only details and the Back to Sources action', async () => {
    const save = vi.spyOn(api, 'saveAzureDiscoveryConfig');
    const test = vi.spyOn(api, 'testAzureDiscoveryConnection');
    const sync = vi.spyOn(api, 'triggerAzureDiscoverySync');
    renderConnectPage(TENANT_ADMIN, '/connect/sources?keep=1');
    fireEvent.click(screen.getByText('Azure').closest('button')!);
    expect(await screen.findByText(/Disabled for the pilot/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Save|Test Connection|Sync now/ })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Back to Sources/ }));
    expect(await screen.findByRole('heading', { name: 'Inventory' })).toBeInTheDocument();
    expect(screen.getByLabelText('Current search')).toHaveTextContent(/^\?keep=1$/);
    expect(save).not.toHaveBeenCalled();
    expect(test).not.toHaveBeenCalled();
    expect(sync).not.toHaveBeenCalled();
  });

  it.each([
    { card: 'BOM Management', title: 'BOM Management' },
    { card: 'GitHub', title: 'GitHub BOM Connector' },
  ])('retains the supported $card workflow and validates input before backend submission', async ({ card, title }) => {
    vi.spyOn(api, 'listBomSources').mockResolvedValue([]);
    vi.spyOn(api, 'listGithubSbomSources').mockResolvedValue([]);
    const submit = vi.spyOn(api, 'bomFetch');
    renderConnectPage(TENANT_ADMIN);
    fireEvent.click(screen.getAllByText(card).find((element) => element.closest('button'))!.closest('button')!);
    fireEvent.click(await screen.findByRole('button', { name: 'CI/CD & pipelines' }));
    expect(screen.getByRole('heading', { name: 'GitHub Auto-Pipeline' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Ingest now' }));
    expect(await screen.findByRole('heading', { name: title })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'URL Fetch' }));
    fireEvent.change(screen.getByPlaceholderText('https://example.com/bom.json'), { target: { value: 'https://fixture.example/bom.json' } });
    fireEvent.click(screen.getByRole('button', { name: 'Ingest SBOM' }));
    expect(await screen.findByText('Choose an existing application or enter a new application name.')).toBeInTheDocument();
    expect(submit).not.toHaveBeenCalled();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders inventory connector failure state from live connector status data', async () => {
    vi.spyOn(api, 'getServiceNowCmdbConfig').mockResolvedValue({
      sourceSystem: 'servicenow',
      configured: true,
      baseUrl: 'https://acme.service-now.example',
      authType: 'BASIC',
      username: 'admin',
      hasCredentialSecret: true,
      installTable: 'cmdb_sam_sw_install',
      discoveryModelTable: 'cmdb_sam_sw_discovery_model',
      ciTable: 'cmdb_ci',
      installQuery: '',
      discoveryQuery: '',
      installFields: 'sys_id',
      discoveryFields: 'sys_id',
      pageSize: 1000,
      enabled: true,
      autoSyncEnabled: true,
      intervalMinutes: 1440,
      lastTestStatus: 'FAILED',
      lastTestMessage: 'credential problem',
      lastTestedAt: '2026-06-07T10:00:00Z',
      lastSyncAt: '2026-06-07T10:30:00Z'
    });
    vi.spyOn(api, 'getSccmCmdbConfig').mockResolvedValue({
      sourceSystem: 'sccm',
      configured: false,
      jdbcUrl: '',
      authType: 'SQL_AUTH',
      username: '',
      hasCredential: false,
      siteCode: '',
      databaseName: 'CM_P01',
      fetchSize: 500,
      queryTimeoutSeconds: 120,
      mockMode: false,
      enabled: true,
      autoSyncEnabled: false,
      intervalMinutes: 1440
    });
    vi.spyOn(api, 'getAwsDiscoveryConfig').mockResolvedValue({
      sourceSystem: 'aws',
      configured: false,
      authType: 'INSTANCE_METADATA',
      accessKeyId: '',
      hasCredential: false,
      crossAccountRoleArn: '',
      externalId: '',
      awsAccountId: undefined,
      regionsJson: '["us-east-1"]',
      resourceTypesJson: '["EC2"]',
      enabled: true,
      autoSyncEnabled: false,
      intervalMinutes: 1440
    });

    renderConnectPage(TENANT_ADMIN);

    expect(await screen.findByText(/last sync failed/i)).toBeInTheDocument();
    expect(screen.getByText('ServiceNow')).toBeInTheDocument();
  });

  it('offers the Jira ticketing connector and says Jira overrides ServiceNow', async () => {
    vi.spyOn(api, 'getJiraTicketingConfig').mockResolvedValue({
      configured: true,
      baseUrl: 'https://acme.atlassian.net',
      authType: 'BASIC',
      username: 'svc-scout@acme.test',
      hasCredentialSecret: true,
      projectKey: 'SEC',
      issueTypeId: '',
      issueTypeName: 'Task',
      defaultLabels: '',
      includePriority: true,
      enabled: true,
      lastTestStatus: 'SUCCESS',
      lastTestedAt: '2026-09-20T09:00:00Z'
    });

    renderConnectPage(TENANT_ADMIN);

    expect(await screen.findByRole('heading', { name: 'Incident & Ticketing Tools' })).toBeInTheDocument();
    expect(screen.getAllByText('Jira').some((element) => element.closest('button') != null)).toBe(true);
    expect(screen.getByText(/Overrides ServiceNow ticketing/i)).toBeInTheDocument();
    expect(screen.getByText(/When Jira is enabled it overrides ServiceNow for new tickets/i)).toBeInTheDocument();
    expect(await screen.findByText(/connection test passed/i)).toBeInTheDocument();
  });

  it('names catalog status in text and never reports a failed or pending configuration read as not configured', async () => {
    vi.spyOn(api, 'getServiceNowCmdbConfig').mockRejectedValue(new Error('config service down'));
    vi.spyOn(api, 'getAwsDiscoveryConfig').mockImplementation(() => new Promise(() => undefined));
    renderConnectPage(TENANT_ADMIN);

    const cardFor = (name: string) => screen.getAllByText(name).find((element) => element.closest('button'))!.closest('button')!;
    await waitFor(() => expect(cardFor('ServiceNow')).toHaveTextContent('Status unavailable — configuration could not be loaded'));
    expect(cardFor('ServiceNow')).not.toHaveTextContent('Not configured');
    expect(cardFor('AWS')).toHaveTextContent('Checking status…');
    // Generic Azure collection is paused (N11): the card says so instead of "Not configured".
    expect(cardFor('Azure')).toHaveTextContent('Paused for the pilot — read-only');
    // A source the catalog does not summarise does not claim a configuration state either.
    expect(cardFor('SBOM API Endpoint')).toHaveTextContent('Open to view status');
    await waitFor(() => expect(cardFor('SCCM/MECM')).toHaveTextContent('Not configured'));
    expect(cardFor('ServiceNow').querySelector('.connect-source-dot')).toHaveClass('connect-source-dot--unknown');
    expect(cardFor('ServiceNow').querySelector('.connect-source-dot')).toHaveAttribute('aria-hidden', 'true');
  });

  it('offers the Google Cloud discovery connector in the Inventory section', async () => {
    vi.spyOn(api, 'listGcpDiscoveryTargets').mockResolvedValue([]);
    renderConnectPage(TENANT_ADMIN);

    const card = screen.getAllByText('Google Cloud').find((element) => element.closest('button'))!.closest('button')!;
    expect(card).toHaveTextContent(/Compute Engine VMs with OS packages/);
    fireEvent.click(card);
    expect(await screen.findByText(/download its JSON key/i)).toBeInTheDocument();
  });

  it('marks a Jira connector whose last connection test failed', async () => {
    vi.spyOn(api, 'getJiraTicketingConfig').mockResolvedValue({
      configured: true,
      baseUrl: 'https://acme.atlassian.net',
      authType: 'BASIC',
      username: 'svc-scout@acme.test',
      hasCredentialSecret: true,
      projectKey: 'SEC',
      issueTypeId: '',
      issueTypeName: 'Task',
      defaultLabels: '',
      includePriority: true,
      enabled: true,
      lastTestStatus: 'FAILED',
      lastTestMessage: 'project unreachable',
      lastTestedAt: '2026-09-20T09:00:00Z'
    });

    renderConnectPage(TENANT_ADMIN);

    // A ticketing connector never syncs inventory, so its health reads as a test result rather
    // than a missing last-sync timestamp.
    expect(await screen.findByText(/last connection test failed/i)).toBeInTheDocument();
  });

  it('keeps platform-owned vulnerability connector management hidden from tenant users', async () => {
    vi.spyOn(api, 'getServiceNowCmdbConfig').mockResolvedValue({
      sourceSystem: 'servicenow',
      configured: false,
      baseUrl: '',
      authType: 'BASIC',
      username: '',
      hasCredentialSecret: false,
      installTable: 'cmdb_sam_sw_install',
      discoveryModelTable: 'cmdb_sam_sw_discovery_model',
      ciTable: 'cmdb_ci',
      installQuery: '',
      discoveryQuery: '',
      installFields: 'sys_id',
      discoveryFields: 'sys_id',
      pageSize: 1000,
      enabled: true,
      autoSyncEnabled: false,
      intervalMinutes: 1440
    });
    vi.spyOn(api, 'getSccmCmdbConfig').mockResolvedValue({
      sourceSystem: 'sccm',
      configured: false,
      jdbcUrl: '',
      authType: 'SQL_AUTH',
      username: '',
      hasCredential: false,
      siteCode: '',
      databaseName: 'CM_P01',
      fetchSize: 500,
      queryTimeoutSeconds: 120,
      mockMode: false,
      enabled: true,
      autoSyncEnabled: false,
      intervalMinutes: 1440
    });
    vi.spyOn(api, 'getAwsDiscoveryConfig').mockResolvedValue({
      sourceSystem: 'aws',
      configured: false,
      authType: 'INSTANCE_METADATA',
      accessKeyId: '',
      hasCredential: false,
      crossAccountRoleArn: '',
      externalId: '',
      awsAccountId: undefined,
      regionsJson: '["us-east-1"]',
      resourceTypesJson: '["EC2"]',
      enabled: true,
      autoSyncEnabled: false,
      intervalMinutes: 1440
    });

    renderConnectPage(TENANT_ADMIN);

    expect(await screen.findByText(/SBOM, CMDB, Cloud discovery, and AI resource inventory sources/i)).toBeInTheDocument();
    expect(screen.queryByText('Connectors')).not.toBeInTheDocument();
    expect(screen.queryByText('NVD Vulnerability Feed')).not.toBeInTheDocument();
  });

  it('shows the tenant sources catalog by default even for an actor who also holds the platform-owner role', async () => {
    // Regression test: a platform owner who has entered a tenant workspace (or a local-dev actor
    // granted every role) must still land on this tenant's connector catalog, not be redirected
    // into platform-owned vulnerability feed administration.
    vi.spyOn(api, 'getServiceNowCmdbConfig').mockResolvedValue({
      sourceSystem: 'servicenow',
      configured: false,
      baseUrl: '',
      authType: 'BASIC',
      username: '',
      hasCredentialSecret: false,
      installTable: 'cmdb_sam_sw_install',
      discoveryModelTable: 'cmdb_sam_sw_discovery_model',
      ciTable: 'cmdb_ci',
      installQuery: '',
      discoveryQuery: '',
      installFields: 'sys_id',
      discoveryFields: 'sys_id',
      pageSize: 1000,
      enabled: true,
      autoSyncEnabled: false,
      intervalMinutes: 1440
    });
    vi.spyOn(api, 'getSccmCmdbConfig').mockResolvedValue({
      sourceSystem: 'sccm',
      configured: false,
      jdbcUrl: '',
      authType: 'SQL_AUTH',
      username: '',
      hasCredential: false,
      siteCode: '',
      databaseName: 'CM_P01',
      fetchSize: 500,
      queryTimeoutSeconds: 120,
      mockMode: false,
      enabled: true,
      autoSyncEnabled: false,
      intervalMinutes: 1440
    });
    vi.spyOn(api, 'getAwsDiscoveryConfig').mockResolvedValue({
      sourceSystem: 'aws',
      configured: false,
      authType: 'INSTANCE_METADATA',
      accessKeyId: '',
      hasCredential: false,
      crossAccountRoleArn: '',
      externalId: '',
      awsAccountId: undefined,
      regionsJson: '["us-east-1"]',
      resourceTypesJson: '["EC2"]',
      enabled: true,
      autoSyncEnabled: false,
      intervalMinutes: 1440
    });

    renderConnectPage({ ...TENANT_ADMIN, roles: ['TENANT_ADMIN', 'PLATFORM_OWNER'] });

    expect(await screen.findByText(/SBOM, CMDB, Cloud discovery, and AI resource inventory sources/i)).toBeInTheDocument();
    expect(screen.queryByText('Connectors')).not.toBeInTheDocument();
    expect(screen.queryByText('NVD Vulnerability Feed')).not.toBeInTheDocument();
  });
});
