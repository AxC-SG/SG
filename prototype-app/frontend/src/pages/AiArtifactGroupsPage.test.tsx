import React from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../test/test-utils';
import { aiArtifactGroupsApi } from '../features/ai-security/artifactGroups';
import { AiArtifactGroupsPage } from './AiArtifactGroupsPage';

describe('AiArtifactGroupsPage', () => {
  afterEach(() => vi.restoreAllMocks());

  it('lists MCP endpoints with unauthenticated usages and opens their members', async () => {
    const list = vi.spyOn(aiArtifactGroupsApi, 'list').mockImplementation(async (kind) => kind === 'MCP_ENDPOINT' ? [{
      id: 'g-1', kind: 'MCP_ENDPOINT', key: 'https://mcp.example.com', displayName: 'mcp.example.com',
      attributes: { providers: ['AWS', 'AZURE'], unauthenticatedUsages: 1, exposure: 'EXTERNAL_ENDPOINT' },
      memberCount: 2, usedByCount: 0, updatedAt: '2026-12-12T00:00:00Z'
    }] : []);
    vi.spyOn(aiArtifactGroupsApi, 'detail').mockResolvedValue({
      group: { id: 'g-1', kind: 'MCP_ENDPOINT', key: 'https://mcp.example.com', displayName: 'mcp.example.com', attributes: {},
        memberCount: 2, usedByCount: 0, updatedAt: '2026-12-12T00:00:00Z' },
      members: [{ memberKind: 'ARTIFACT', memberId: 'art-1', role: 'MEMBER', name: 'support-agent mcp', provider: 'AZURE',
        nativeKind: 'AZURE_FOUNDRY_MCP_SERVER', attributes: {} }]
    });
    renderWithProviders(<AiArtifactGroupsPage />);

    expect(await screen.findByText('mcp.example.com')).toBeInTheDocument();
    expect(screen.getByText('1 of 2 without auth')).toBeInTheDocument();
    expect(screen.getByText('AWS, AZURE')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Members of mcp.example.com' }));
    expect(await screen.findByRole('link', { name: 'support-agent mcp' })).toHaveAttribute('href', '/inventory/ai/art-1');

    fireEvent.click(screen.getByRole('button', { name: 'Models' }));
    await waitFor(() => expect(list).toHaveBeenCalledWith('MODEL'));
    expect(await screen.findByText('No model deployments have been discovered.')).toBeInTheDocument();
  });

  it('shows an error state with retry', async () => {
    vi.spyOn(aiArtifactGroupsApi, 'list').mockRejectedValue(new Error('boom'));
    renderWithProviders(<AiArtifactGroupsPage />);
    expect(await screen.findByText('AI artifact groups are unavailable right now.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry AI artifact groups' })).toBeInTheDocument();
  });
});
