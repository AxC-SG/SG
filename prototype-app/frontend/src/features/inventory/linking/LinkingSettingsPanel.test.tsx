import React from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../../../test/test-utils';
import { canonicalAssetsApi } from './api';
import { LinkingSettingsPanel } from './LinkingSettingsPanel';
import type { CanonicalReaders } from './types';

const READERS: CanonicalReaders = {
  INVENTORY_HOSTS: false, ASSET_COUNTS: false, FINDINGS_GROUPING: true, SLA: false, OWNERSHIP: false, TICKETS: false, CAMPAIGNS: false
};

describe('LinkingSettingsPanel', () => {
  afterEach(() => vi.restoreAllMocks());

  it('switches readers, pauses linking and manages exclusions', async () => {
    vi.spyOn(canonicalAssetsApi, 'settings').mockResolvedValue({ autoLinkPaused: false });
    vi.spyOn(canonicalAssetsApi, 'readers').mockResolvedValue(READERS);
    vi.spyOn(canonicalAssetsApi, 'exclusions').mockResolvedValue([
      { id: 'x-1', kind: 'SERIAL', value: 'vmware-42', reason: 'clones', createdBy: 'admin', createdAt: '2026-12-12T00:00:00Z' }
    ]);
    const setReader = vi.spyOn(canonicalAssetsApi, 'setReader').mockResolvedValue({ ...READERS, SLA: true });
    const setPaused = vi.spyOn(canonicalAssetsApi, 'setPaused').mockResolvedValue({ autoLinkPaused: true });
    const add = vi.spyOn(canonicalAssetsApi, 'addExclusion').mockResolvedValue({
      id: 'x-2', kind: 'MAC', value: '001a2b3c4d5e', reason: null, createdBy: 'admin', createdAt: '2026-12-12T00:00:00Z'
    });
    const remove = vi.spyOn(canonicalAssetsApi, 'removeExclusion').mockResolvedValue(undefined);
    renderWithProviders(<LinkingSettingsPanel />);

    const grouping = await screen.findByRole('checkbox', { name: /Findings grouping/ });
    await waitFor(() => expect(grouping).toBeChecked());
    fireEvent.click(screen.getByRole('checkbox', { name: /^SLA/ }));
    await waitFor(() => expect(setReader).toHaveBeenCalledWith('SLA', true));

    fireEvent.click(screen.getByRole('checkbox', { name: /Pause automatic linking/ }));
    await waitFor(() => expect(setPaused).toHaveBeenCalledWith(true));

    expect(await screen.findByText('vmware-42')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Exclusion kind'), { target: { value: 'MAC' } });
    fireEvent.change(screen.getByLabelText('Excluded value'), { target: { value: '00:1A:2B:3C:4D:5E' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add exclusion' }));
    await waitFor(() => expect(add).toHaveBeenCalledWith('MAC', '00:1A:2B:3C:4D:5E', ''));
    fireEvent.click(screen.getByRole('button', { name: 'Remove vmware-42' }));
    await waitFor(() => expect(remove).toHaveBeenCalledWith('x-1'));
  });

  it('reports a failed change', async () => {
    vi.spyOn(canonicalAssetsApi, 'settings').mockResolvedValue({ autoLinkPaused: false });
    vi.spyOn(canonicalAssetsApi, 'readers').mockResolvedValue(READERS);
    vi.spyOn(canonicalAssetsApi, 'exclusions').mockResolvedValue([]);
    vi.spyOn(canonicalAssetsApi, 'setReader').mockRejectedValue(new Error('Forbidden'));
    renderWithProviders(<LinkingSettingsPanel />);
    fireEvent.click(await screen.findByRole('checkbox', { name: /Tickets/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Forbidden');
    expect(screen.getByText('No values added for this workspace.')).toBeInTheDocument();
  });
});
