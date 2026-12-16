import { lazy, Suspense } from 'react';
import type { BomComponentSummaryItem } from '../../api/client';
import type { SourceGraph } from '../package-intelligence/graph';
const DependencyGraph = lazy(() => import('../package-intelligence/PackageDependencyGraph'));

/** Each source node is an exact application/version observation, never an unversioned union. */
export function componentDependencyGraph(members: BomComponentSummaryItem[], inventory: BomComponentSummaryItem[]): SourceGraph {
  const nodes: NonNullable<SourceGraph['nodes']> = [];
  const edges: NonNullable<SourceGraph['edges']> = [];
  for (const member of members) {
    const fromNode = nodes.length;
    nodes.push({ label: `${member.purl ?? member.packageName} · ${member.assetName}` });
    for (const coordinate of new Set(member.directDependencyKeys ?? [])) {
      const target = inventory.find(item => item.assetId === member.assetId && (item.purl === coordinate || item.componentId === coordinate));
      edges.push({ fromNode, toNode: nodes.length });
      nodes.push({ label: `${target?.purl ?? coordinate} · ${member.assetName}`, coordinate: target?.purl ?? coordinate,
        componentId: target?.componentId, licenses: target?.license ? [target.license] : undefined });
    }
  }
  return { nodes, edges };
}

export function UnifiedComponentDependencies({ members, inventory, onSelectComponent }: {
  members: BomComponentSummaryItem[]; inventory: BomComponentSummaryItem[];
  onSelectComponent: (coordinate: string, componentId?: string) => void;
}) {
  const graph = componentDependencyGraph(members, inventory);
  return <section className="panel package-security-card component-dependency-widget" aria-label="Dependency graph">
    <h4>Dependency graph</h4>
    {members.some(item => item.directDependencyKeys === undefined) && <p role="status">Imported dependency coverage is unavailable for some component records. Missing edges do not establish that there are no dependencies.</p>}
    <p className="panel-caption">Direct dependencies declared in active BOMs. Each source retains its application and version.</p>
    <Suspense fallback={<p role="status">Loading dependency graph…</p>}>
      <DependencyGraph upstream={{}} importedDirect={[]} root="" declaredGraph={graph} onSelectComponent={onSelectComponent} />
    </Suspense>
  </section>;
}
