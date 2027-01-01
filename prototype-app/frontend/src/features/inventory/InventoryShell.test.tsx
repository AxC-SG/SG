import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PageHeaderRegistryContext } from '../../app/pageHeaderState';
import { renderWithProviders } from '../../test/test-utils';
import { InventoryShell } from './InventoryShell';

function renderShell(titleInTopBar?: boolean) {
  const register = vi.fn();
  renderWithProviders(
    <PageHeaderRegistryContext.Provider value={{ register, clear: vi.fn() }}>
      <InventoryShell title="Prompts" description="Every prompt." titleInTopBar={titleInTopBar}>Rows</InventoryShell>
    </PageHeaderRegistryContext.Provider>,
  );
  return register;
}

describe('InventoryShell', () => {
  it('moves the title to the top bar without repeating it on the page', () => {
    const register = renderShell(true);
    expect(register).toHaveBeenCalledWith(expect.objectContaining({ title: 'Prompts' }));
    expect(screen.queryByRole('heading', { name: 'Prompts' })).not.toBeInTheDocument();
    expect(screen.getByText('Every prompt.')).toBeInTheDocument();
  });

  it('keeps the page heading by default', () => {
    const register = renderShell();
    expect(register).not.toHaveBeenCalled();
    expect(screen.getByRole('heading', { name: 'Prompts' })).toBeInTheDocument();
  });
});
