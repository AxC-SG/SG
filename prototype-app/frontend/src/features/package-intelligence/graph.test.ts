import { describe, expect, it } from 'vitest';
import { layoutPackageGraph } from './graph';
describe('Bounded package graph preview', () => {
  it('limits large cyclic graphs and discards invalid references', () => {
    const nodes = Array.from({ length: 2000 }, (_, index) => ({ label: `package-${index}` }));
    const edges = Array.from({ length: 1999 }, (_, index) => ({ fromNode: index, toNode: index + 1 }));
    edges.push({ fromNode: -1, toNode: 0 }, { fromNode: 0, toNode: 9999 }, { fromNode: 1, toNode: 0 });
    const view = layoutPackageGraph({ nodes, edges });
    expect(view.nodes).toHaveLength(100);expect(view.truncated).toBe(true);
    expect(view.edges.every(edge => Number(edge.source) >= 0 && Number(edge.target) < 100)).toBe(true);
    expect(view.nodes.every(node => Number.isFinite(node.position.x) && Number.isFinite(node.position.y))).toBe(true);
  });
  it('keeps an empty imported view distinct from upstream dependency evidence', () => {
    const view = layoutPackageGraph({ nodes: [{ label: 'selected component' }], edges: [] });
    expect(view.nodes).toHaveLength(1);expect(view.edges).toHaveLength(0);expect(view.truncated).toBe(false);
    expect(view.nodes[0].data.label).toBe('selected component');
  });
});
