import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import type { EndpointAiTool, EndpointAiToolsSummary } from '../api/client';
import { renderWithProviders } from '../test/test-utils';
import { AiEndpointToolsPage } from './AiEndpointToolsPage';

function tool(overrides: Partial<EndpointAiTool> = {}): EndpointAiTool {
  return {
    key: 'cursor',
    name: 'Cursor',
    aiSoftwareClass: 'CODING_AGENT',
    aiSoftwareClassLabel: 'Coding agent or AI desktop app',
    machineCount: 2,
    openFindings: 1,
    versions: [{ version: '0.42.3', machineCount: 1, openFindings: 1 }, { version: '0.41.0', machineCount: 1, openFindings: 0 }],
    sources: ['intune', 'servicenow'],
    lastObservedAt: '2026-12-12T10:00:00Z',
    ...overrides,
  };
}

function summary(tools: EndpointAiTool[]): EndpointAiToolsSummary {
  return {
    tools,
    machineCount: 2,
    sources: ['intune', 'servicenow'],
    truncated: false,
    coverageNote: 'Command-line installs are usually not reported as installed applications.',
  };
}

describe('AiEndpointToolsPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('lists AI tools with machine counts, versions, sources and the coverage note', async () => {
    vi.spyOn(api, 'listEndpointAiTools').mockResolvedValue(summary([tool()]));
    renderWithProviders(<AiEndpointToolsPage />, { route: '/inventory/ai/endpoint-tools' });

    expect(await screen.findByRole('link', { name: 'Cursor' })).toHaveAttribute('href', '/inventory/ai/endpoint-tools?tool=cursor');
    expect(screen.getByText('0.42.3 (+1 more)')).toBeInTheDocument();
    expect(screen.getByText('Intune, ServiceNow')).toBeInTheDocument();
    expect(screen.getByText(/2 machines run a known AI tool, reported by Intune, ServiceNow/)).toBeInTheDocument();
    expect(screen.getByText(/Command-line installs/)).toBeInTheDocument();
  });

  it('shows the machines of the selected tool with linked sources', async () => {
    vi.spyOn(api, 'listEndpointAiTools').mockResolvedValue(summary([tool()]));
    const machines = vi.spyOn(api, 'listEndpointAiToolMachines').mockResolvedValue({
      tool: tool(),
      truncated: false,
      machines: [{
        machineId: 'canonical-1', assetId: 'asset-1', assetName: 'dev-laptop-7', version: '0.42.3',
        sources: ['intune', 'servicenow'], reportingHosts: 2, openFindings: 1, lastObservedAt: '2026-12-12T10:00:00Z',
      }],
    });
    renderWithProviders(<AiEndpointToolsPage />, { route: '/inventory/ai/endpoint-tools?tool=cursor' });

    expect(await screen.findByRole('link', { name: 'dev-laptop-7' })).toHaveAttribute('href', '/inventory/hosts/asset-1');
    expect(screen.getByText('Linked from 2 source records')).toBeInTheDocument();
    expect(screen.getByText('Cursor: versions and machines')).toBeInTheDocument();
    expect(machines).toHaveBeenCalledWith('cursor');
  });

  it('shows an empty state when no source reports an AI tool', async () => {
    vi.spyOn(api, 'listEndpointAiTools').mockResolvedValue(summary([]));
    renderWithProviders(<AiEndpointToolsPage />, { route: '/inventory/ai/endpoint-tools' });
    expect(await screen.findByText(/No source has reported a known AI tool/)).toBeInTheDocument();
  });

  it('shows an error with a retry when the list cannot be loaded', async () => {
    vi.spyOn(api, 'listEndpointAiTools').mockRejectedValue(new Error('boom'));
    renderWithProviders(<AiEndpointToolsPage />, { route: '/inventory/ai/endpoint-tools' });
    expect(await screen.findByText('AI tools on endpoints could not be loaded.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry AI tools' })).toBeInTheDocument();
  });
});
