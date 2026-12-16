import { fireEvent, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../../test/test-utils';
import PackageDependencyGraph from './PackageDependencyGraph';
vi.mock('@xyflow/react', async importOriginal => {
  const actual = await importOriginal<typeof import('@xyflow/react')>();
  return { ...actual, ReactFlowProvider: ({ children }: { children: React.ReactNode }) => <>{children}</>,
    ReactFlow: () => <div>Graph canvas</div>, Background: () => null, Controls: () => null,
    useReactFlow: () => ({ fitView: vi.fn() }) };
});
describe('Package dependency views', () => {
  it('defaults to graph and lists the selected source relationships', () => {
    renderWithProviders(<PackageDependencyGraph root="root@1" importedDirect={['imported@2']} upstream={{ nodes: [{ label: 'root@1' }, { label: 'upstream@3' }], edges: [{ fromNode: 0, toNode: 1 }] }} />);
    expect(screen.getByRole('switch', { name: 'List view' })).toHaveAttribute('aria-checked', 'false');
    fireEvent.click(screen.getByRole('switch', { name: 'List view' }));
    expect(screen.getByRole('columnheader', { name: 'Declared licenses' })).toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'imported@2' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Upstream resolution' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('switch', { name: 'List view' }));
    expect(screen.getByText('Graph canvas')).toBeInTheDocument();
  });
  it('uses upstream evidence when imported relationships are absent', () => {
    renderWithProviders(<PackageDependencyGraph root="root@1" importedDirect={[]} upstream={{ nodes: [{ label: 'root@1' }, { label: 'upstream@3', licenses: ['MIT'] }], edges: [{ fromNode: 0, toNode: 1 }] }} />);
    fireEvent.click(screen.getByRole('switch', { name: 'List view' }));
    expect(screen.getByRole('cell', { name: 'upstream@3' })).toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'MIT' })).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Active' })).not.toBeInTheDocument();
  });
  it('opens the component selected from the dependency list', () => {
    const select = vi.fn();
    renderWithProviders(<PackageDependencyGraph root="root@1" importedDirect={['NPM:event-target-shim@5.0.1']} upstream={{}} onSelectComponent={select} />);
    fireEvent.click(screen.getByRole('switch', { name: 'List view' }));
    fireEvent.click(screen.getByRole('button', { name: 'NPM:event-target-shim@5.0.1' }));
    expect(select).toHaveBeenCalledWith('NPM:event-target-shim@5.0.1');
  });
  it('keeps declared graph targets and all list rows beyond the visual preview limit', () => {
    const select = vi.fn();
    const nodes = [{ label: 'root@1 · app-a' }, ...Array.from({ length: 110 }, (_, index) => ({ label: `child@${index} · app-a`, coordinate: `pkg:npm/child@${index}`, componentId: `child-${index}` }))];
    renderWithProviders(<PackageDependencyGraph root="" importedDirect={[]} upstream={{}} declaredGraph={{ nodes, edges: nodes.slice(1).map((_, index) => ({ fromNode: 0, toNode: index + 1 })) }} onSelectComponent={select} />);
    fireEvent.click(screen.getByRole('switch', { name: 'List view' }));
    fireEvent.click(screen.getByRole('button', { name: 'child@109 · app-a' }));
    expect(select).toHaveBeenCalledWith('pkg:npm/child@109', 'child-109');
    expect(screen.getAllByRole('row')).toHaveLength(111);
  });
  it('explains a source with no returned relationships', () => {
    renderWithProviders(<PackageDependencyGraph root="root@1" importedDirect={[]} upstream={{}} />);
    fireEvent.click(screen.getByRole('switch', { name: 'List view' }));
    expect(screen.getByText('No dependency relationships returned for this source.')).toBeInTheDocument();
  });
});
