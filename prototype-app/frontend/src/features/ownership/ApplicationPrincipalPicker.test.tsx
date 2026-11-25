import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ApplicationPrincipalPicker } from './ApplicationPrincipalPicker';

afterEach(() => vi.restoreAllMocks());

describe('ApplicationPrincipalPicker', () => {
  it('pickerListsOnlyActiveMembers: offers what the server returns by name and reports the chosen ID', async () => {
    const list = vi.spyOn(api, 'listOwnershipPrincipals').mockResolvedValue([{ id: 'p-1', displayName: 'Ada Active' }, { id: 'p-2', displayName: 'Bo Active' }]);
    const onChange = vi.fn();
    renderWithProviders(<ApplicationPrincipalPicker value={null} onChange={onChange} label="Assignee" />);
    expect(await screen.findByRole('option', { name: 'Ada Active' })).toBeInTheDocument();
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['Unassigned', 'Ada Active', 'Bo Active']);
    expect(list).toHaveBeenCalledWith({ q: undefined, limit: 25 });
    fireEvent.change(screen.getByLabelText('Assignee'), { target: { value: 'p-2' } });
    expect(onChange).toHaveBeenCalledWith('p-2');
    fireEvent.change(screen.getByLabelText('Assignee'), { target: { value: '' } });
    expect(onChange).toHaveBeenLastCalledWith(null);
  });

  it('searches by name after a pause', async () => {
    const list = vi.spyOn(api, 'listOwnershipPrincipals').mockResolvedValue([]);
    renderWithProviders(<ApplicationPrincipalPicker value={null} onChange={vi.fn()} label="Assignee" />);
    fireEvent.change(screen.getByLabelText('Assignee — search people'), { target: { value: ' ada ' } });
    await waitFor(() => expect(list).toHaveBeenCalledWith({ q: 'ada', limit: 25 }));
    expect(await screen.findByText('No active members match.')).toBeInTheDocument();
  });

  it('names a stored ID that is not in the results, and flags one that is no longer active', async () => {
    vi.spyOn(api, 'listOwnershipPrincipals').mockResolvedValue([]);
    const get = vi.spyOn(api, 'getOwnershipPrincipal').mockResolvedValueOnce({ id: 'p-9', displayName: 'Cy Stored' })
      .mockRejectedValueOnce(new ApiError('not found', 404));
    const { unmount } = renderWithProviders(<ApplicationPrincipalPicker value="p-9" onChange={vi.fn()} label="Lead" />);
    expect(await screen.findByRole('option', { name: 'Cy Stored' })).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith('p-9');
    unmount();
    renderWithProviders(<ApplicationPrincipalPicker value="p-gone" onChange={vi.fn()} label="Lead" />);
    expect(await screen.findByRole('option', { name: 'Unavailable member' })).toBeInTheDocument();
  });

  it('shows a plain error when people cannot be loaded', async () => {
    vi.spyOn(api, 'listOwnershipPrincipals').mockRejectedValue(new Error('down'));
    renderWithProviders(<ApplicationPrincipalPicker value={null} onChange={vi.fn()} label="Assignee" />);
    expect(await screen.findByRole('alert')).toHaveTextContent('People could not be loaded.');
  });
});
