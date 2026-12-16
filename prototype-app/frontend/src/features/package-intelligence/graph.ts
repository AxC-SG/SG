import dagre from '@dagrejs/dagre';
import { Position, type Edge, type Node } from '@xyflow/react';
import type { VersionKey } from './api';
export type SourceGraph = { nodes?: { versionKey?: VersionKey; label?: string; coordinate?: string; componentId?: string; licenses?: string[] }[]; edges?: { fromNode: number; toNode: number }[] };
export function layoutPackageGraph(source: SourceGraph): { nodes: Node[]; edges: Edge[]; truncated: boolean } {
  const selected = (source.nodes ?? []).slice(0, 100);
  const edges = (source.edges ?? []).filter(edge => Number.isInteger(edge.fromNode) && Number.isInteger(edge.toNode) && edge.fromNode >= 0 && edge.toNode >= 0 && edge.fromNode < selected.length && edge.toNode < selected.length).slice(0, 300);
  const layout = new dagre.graphlib.Graph();layout.setGraph({ rankdir: 'LR', ranksep: 60, nodesep: 30 });layout.setDefaultEdgeLabel(() => ({}));
  selected.forEach((_, index) => layout.setNode(String(index), { width: 220, height: 65 }));
  edges.forEach(edge => layout.setEdge(String(edge.fromNode), String(edge.toNode)));
  dagre.layout(layout);
  return {
    nodes: selected.map((node, index) => {
      const label = node.label ?? `${node.versionKey?.name ?? 'Unknown'}@${node.versionKey?.version ?? '?'}`;
      const position = layout.node(String(index));
      return { id: String(index), sourcePosition: Position.Right, targetPosition: Position.Left, data: { label: label.length > 90 ? `${label.slice(0, 87)}…` : label }, ariaLabel: label, position: { x: position.x - 110, y: position.y - 32 },
        style: { width: 220, minHeight: 65, background: 'var(--dp-surface)', color: 'var(--dp-text)', border: `1px solid var(${index === 0 ? '--dp-accent' : '--dp-border'})` } };
    }),
    edges: edges.map((edge, index) => ({ id: `${edge.fromNode}-${edge.toNode}-${index}`, source: String(edge.fromNode), target: String(edge.toNode) })),
    truncated: (source.nodes?.length ?? 0) > selected.length || (source.edges?.length ?? 0) > edges.length,
  };
}
