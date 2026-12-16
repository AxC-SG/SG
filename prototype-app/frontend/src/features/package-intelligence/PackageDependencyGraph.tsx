import { useEffect, useMemo, useState } from 'react';
import { Background, Controls, ReactFlow, ReactFlowProvider, useReactFlow, type Node, type Edge } from '@xyflow/react';
import { layoutPackageGraph, type SourceGraph } from './graph';

/** Uses the existing graph library and theme tokens; upstream nodes never become inventory. */
export default function PackageDependencyGraph({ upstream, importedDirect, root, onSelectComponent, declaredGraph }: { onSelectComponent?: (coordinate: string, componentId?: string) => void; declaredGraph?: SourceGraph; upstream: SourceGraph; importedDirect: string[]; root: string }) {
  const [display, setDisplay] = useState<'graph' | 'list'>('graph');
  const view = declaredGraph || importedDirect.length ? 'imported' : 'upstream';
  const imported = useMemo<SourceGraph>(() => ({ nodes: [{ label: root }, ...importedDirect.map(label => ({ label }))], edges: importedDirect.map((_, index) => ({ fromNode: 0, toNode: index + 1 })) }), [importedDirect, root]);
  const source = declaredGraph ?? (view === 'imported' ? imported : upstream);
  const graph = useMemo(() => layoutPackageGraph(source), [source]);
  return <section className="package-dependency-graph" aria-label="Package dependency graph">
    <div className="component-dependency-toggle" role="group" aria-label="Dependency view">
      <span>Graph</span>
      <button type="button" role="switch" aria-label="List view" aria-checked={display === 'list'} className="component-view-switch" onClick={() => setDisplay(value => value === 'graph' ? 'list' : 'graph')}><span /></button>
      <span>List</span>
    </div>
    <p className="panel-caption">{view === 'imported' ? 'Direct edges declared for this component in associated active BOMs. This is not the full application graph.' : 'Generic upstream resolution, including transitive dependencies. These nodes are not observed installations or additional imported components.'}</p>
    {display === 'graph' && graph.truncated ? <p role="status">Visual preview is limited to 100 nodes and 300 edges. The preview does not establish graph completeness.</p> : null}
    <div className="component-dependency-content">
      {display === 'graph' ? <ReactFlowProvider><Canvas nodes={graph.nodes} edges={graph.edges} /></ReactFlowProvider> : (
        <div className="table-scroll" style={{ height: '100%', overflow: 'auto' }}>
          {source.edges?.length ? <table className="data-table component-dependency-list"><thead><tr><th>Used by</th><th>Component</th><th>Is direct</th><th>Declared licenses</th></tr></thead><tbody>
            {source.edges.map((edge, index) => {
              const from = source.nodes?.[edge.fromNode];
              const target = source.nodes?.[edge.toNode];
              const label = target?.label ?? `${target?.versionKey?.name ?? 'Unknown'}@${target?.versionKey?.version ?? '?'}`;
              return <tr key={`${edge.fromNode}:${edge.toNode}:${index}`}>
                <td>{from?.label ?? `${from?.versionKey?.name ?? 'Unknown'}@${from?.versionKey?.version ?? '?'}`}</td>
                <td>{onSelectComponent ? <button type="button" className="btn-link" onClick={() => target?.componentId ? onSelectComponent(target.coordinate ?? label, target.componentId) : onSelectComponent(target?.coordinate ?? label)}>{label}</button> : label}</td>
                <td>{view === 'imported' || edge.fromNode === 0 ? 'Yes' : 'No'}</td>
                <td>{target?.licenses?.join(', ') || 'Unknown'}</td>
              </tr>;
            })}
          </tbody></table> : <p>No dependency relationships returned for this source.</p>}
          <p className="panel-caption">License declarations are shown only when returned by the dependency evidence.</p>
        </div>
      )}
    </div>
  </section>;
}

function Canvas({ nodes, edges }: { nodes: Node[]; edges: Edge[] }) {
  const { fitView } = useReactFlow();
  useEffect(() => { const frame = requestAnimationFrame(() => { void fitView({ padding: 0.2 }); }); return () => cancelAnimationFrame(frame); }, [nodes, edges, fitView]);
  return <ReactFlow nodes={nodes} edges={edges} fitView nodesDraggable={false} nodesConnectable={false} proOptions={{ hideAttribution: true }} aria-label="Dependency relationships"><Background /><Controls showInteractive={false} /></ReactFlow>;
}
