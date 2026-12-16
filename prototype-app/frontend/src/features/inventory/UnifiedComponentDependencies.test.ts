import { describe, expect, it } from 'vitest';
import type { BomComponentSummaryItem } from '../../api/client';
import { componentDependencyGraph } from './UnifiedComponentDependencies';
const item = (id: string, purl: string, assetId: string, keys: string[] = []) => ({ componentId: id, purl, packageName: 'package', assetId, assetName: assetId, directDependencyKeys: keys } as BomComponentSummaryItem);
describe('unified component dependencies', () => {
  it('retains source application/version edges and resolves targets within that application', () => {
    const first = item('p1', 'pkg:npm/root@1', 'app-a', ['pkg:npm/child@1', 'pkg:npm/child@1']);
    const second = item('p2', 'pkg:npm/root@2', 'app-b', ['pkg:npm/child@2']);
    const targetA = item('c1', 'pkg:npm/child@1', 'app-a');
    const targetB = item('c2', 'pkg:npm/child@2', 'app-b');
    const wrongApp = item('wrong', 'pkg:npm/child@1', 'app-other');
    const graph = componentDependencyGraph([first, second], [wrongApp, targetA, targetB]);
    expect(graph.edges).toEqual([{ fromNode: 0, toNode: 1 }, { fromNode: 2, toNode: 3 }]);
    expect(graph.nodes?.[0].label).toBe('pkg:npm/root@1 · app-a');
    expect(graph.nodes?.[2].label).toBe('pkg:npm/root@2 · app-b');
    expect(graph.nodes?.[1].componentId).toBe('c1');
    expect(graph.nodes?.[3].componentId).toBe('c2');
    expect(componentDependencyGraph([second], [targetA, targetB]).nodes?.[1].componentId).toBe('c2');
  });
  it('preserves unresolved dependency evidence without linking it to another application', () => {
    const graph = componentDependencyGraph([item('p1', 'pkg:npm/root@1', 'app-a', ['pkg:npm/missing@1'])], [item('wrong', 'pkg:npm/missing@1', 'app-b')]);
    expect(graph.nodes?.[1].coordinate).toBe('pkg:npm/missing@1');
    expect(graph.nodes?.[1].componentId).toBeUndefined();
  });
});
