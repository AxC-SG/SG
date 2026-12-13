import { useEffect, useMemo, useState } from 'react';
import { Background, Controls, ReactFlow, ReactFlowProvider, useReactFlow, type Node, type Edge } from '@xyflow/react';
import { layoutPackageGraph, type SourceGraph } from './graph';

/** Uses the existing graph library and theme tokens; upstream nodes never become inventory. */
export default function PackageDependencyGraph({ upstream, importedDirect, root }: { upstream: SourceGraph; importedDirect: string[]; root: string }) {
  const [view, setView] = useState<'imported' | 'upstream'>('imported');
  const imported = useMemo<SourceGraph>(() => ({ nodes: [{ label: root }, ...importedDirect.map(label => ({ label }))], edges: importedDirect.map((_, index) => ({ fromNode: 0, toNode: index + 1 })) }), [importedDirect, root]);
  const graph = useMemo(() => layoutPackageGraph(view === 'imported' ? imported : upstream), [view, imported, upstream]);
  return <section className="package-dependency-graph" aria-label="Package dependency graph">
    <div className="filter-row"><button className="btn btn-secondary" type="button" aria-pressed={view === 'imported'} onClick={() => setView('imported')}>Imported direct edges</button>{' '}
      <button className="btn btn-secondary" type="button" aria-pressed={view === 'upstream'} onClick={() => setView('upstream')}>Upstream resolution</button></div>
    <p className="panel-caption">{view === 'imported' ? 'Direct edges declared for this component in associated active BOMs. This is not the full application graph.' : 'Generic upstream resolution, including transitive dependencies. These nodes are not observed installations or additional imported components.'}</p>
    {graph.truncated ? <p role="status">Visual preview is limited to 100 nodes and 300 edges. The preview does not establish graph completeness.</p> : null}
    <div style={{ height: 360, border: '1px solid var(--dp-border)', background: 'var(--dp-bg)' }}>
      <ReactFlowProvider><Canvas nodes={graph.nodes} edges={graph.edges} /></ReactFlowProvider>
    </div>
  </section>;
}

function Canvas({ nodes, edges }: { nodes: Node[]; edges: Edge[] }) {
  const { fitView } = useReactFlow();
  useEffect(() => { const frame = requestAnimationFrame(() => { void fitView({ padding: 0.2 }); }); return () => cancelAnimationFrame(frame); }, [nodes, edges, fitView]);
  return <ReactFlow nodes={nodes} edges={edges} fitView nodesDraggable={false} nodesConnectable={false} proOptions={{ hideAttribution: true }} aria-label="Dependency relationships"><Background /><Controls showInteractive={false} /></ReactFlow>;
}
