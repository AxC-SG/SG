import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import type { EndpointAiTool } from '../api/client';
import { AsyncSection } from '../components/AsyncSection';
import { InventoryShell } from '../features/inventory/InventoryShell';
import { pathForAiEndpointTools, pathForInventoryHostAsset } from '../app/routes';

const SOURCE_LABELS: Record<string, string> = {
  servicenow: 'ServiceNow',
  sccm: 'SCCM',
  intune: 'Intune',
  aws: 'AWS',
  'aws-ssm': 'AWS',
  gcp: 'GCP',
  csv: 'CSV',
};

function sourceLabel(source: string): string {
  return SOURCE_LABELS[source.toLowerCase()] ?? source;
}

function versionSummary(tool: EndpointAiTool): string {
  const [top, ...rest] = tool.versions;
  if (!top) return '—';
  return rest.length === 0 ? top.version : `${top.version} (+${rest.length} more)`;
}

/**
 * AI Inventory → AI tools on endpoints: AI applications that host-software sources report as installed, counted
 * per machine (linked hosts count once). Selecting a tool lists its machines and their current version.
 */
export function AiEndpointToolsPage() {
  const [searchParams] = useSearchParams();
  const selectedKey = searchParams.get('tool');
  const toolsQuery = useQuery({ queryKey: ['endpoint-ai-tools'], queryFn: api.listEndpointAiTools });
  const machinesQuery = useQuery({
    queryKey: ['endpoint-ai-tools', selectedKey, 'machines'],
    queryFn: () => api.listEndpointAiToolMachines(selectedKey ?? ''),
    enabled: Boolean(selectedKey),
  });

  const summary = toolsQuery.data;
  const tools = summary?.tools ?? [];
  const selected = machinesQuery.data;

  return (
    <InventoryShell
      titleInTopBar
      eyebrow="AI inventory"
      title="AI Tools on Endpoints"
      description="AI applications installed on laptops and servers, from every source that reports installed software."
      legacyClassName="ai-security-page"
    >
      <section className="panel ai-security-table-panel">
        <div className="panel-header">
          <div>
            <h3>AI tools</h3>
            <p className="panel-caption">
              {summary
                ? `${summary.machineCount.toLocaleString()} machine${summary.machineCount === 1 ? '' : 's'} run a known AI tool`
                  + (summary.sources.length ? `, reported by ${summary.sources.map(sourceLabel).join(', ')}.` : '.')
                  + ' A machine reported by several sources counts once.'
                : 'Machines running a known AI tool.'}
            </p>
            {summary && <p className="panel-caption">{summary.coverageNote}</p>}
            {summary?.truncated && <p className="panel-caption">Showing part of a very large inventory.</p>}
          </div>
        </div>
        <AsyncSection
          state={!summary ? (toolsQuery.isError ? 'error' : 'pending') : tools.length === 0 ? 'empty' : 'ready'}
          loadingLabel="Loading AI tools…"
          emptyMessage="No source has reported a known AI tool installed on an endpoint yet."
          errorMessage="AI tools on endpoints could not be loaded."
          refreshError={toolsQuery.isError && summary ? 'AI tools could not be refreshed; showing the last loaded list.' : undefined}
          onRetry={() => void toolsQuery.refetch()}
          retryLabel="Retry AI tools"
          retrying={toolsQuery.isFetching}
        >
          <table className="data-table">
            <thead>
              <tr><th>Tool</th><th>Type</th><th>Machines</th><th>Versions</th><th>Open findings</th><th>Sources</th></tr>
            </thead>
            <tbody>
              {tools.map((tool) => (
                <tr key={tool.key} aria-selected={tool.key === selectedKey}>
                  <td><Link to={pathForAiEndpointTools(tool.key)}>{tool.name}</Link></td>
                  <td>{tool.aiSoftwareClassLabel ?? '—'}</td>
                  <td>{tool.machineCount.toLocaleString()}</td>
                  <td className="mono" title={tool.versions.map((v) => `${v.version}: ${v.machineCount}`).join('\n')}>
                    {versionSummary(tool)}
                  </td>
                  <td>{tool.openFindings.toLocaleString()}</td>
                  <td>{tool.sources.map(sourceLabel).join(', ') || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </AsyncSection>
      </section>

      {selectedKey && (
        <section className="panel ai-security-table-panel">
          <div className="panel-header">
            <div>
              <h3>{selected ? `${selected.tool.name}: versions and machines` : 'Machines'}</h3>
              <p className="panel-caption">
                Each machine shows the version observed most recently across its sources.
              </p>
            </div>
          </div>
          <AsyncSection
            state={!selected ? (machinesQuery.isError ? 'error' : 'pending') : selected.machines.length === 0 ? 'empty' : 'ready'}
            loadingLabel="Loading machines…"
            emptyMessage="No machine runs this tool."
            errorMessage="No endpoint runs this AI tool, or its machines could not be loaded."
            onRetry={() => void machinesQuery.refetch()}
            retryLabel="Retry machines"
            retrying={machinesQuery.isFetching}
          >
            {selected && (
              <>
                <table className="data-table">
                  <thead><tr><th>Version</th><th>Machines</th><th>Open findings</th></tr></thead>
                  <tbody>
                    {selected.tool.versions.map((version) => (
                      <tr key={version.version}>
                        <td className="mono">{version.version}</td>
                        <td>{version.machineCount.toLocaleString()}</td>
                        <td>{version.openFindings.toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <table className="data-table">
                  <thead>
                    <tr><th>Machine</th><th>Version</th><th>Sources</th><th>Open findings</th><th>Last seen</th></tr>
                  </thead>
                  <tbody>
                    {selected.machines.map((machine) => (
                      <tr key={machine.machineId}>
                        <td>
                          <Link to={pathForInventoryHostAsset(machine.assetId)}>{machine.assetName ?? machine.assetId}</Link>
                          {machine.reportingHosts > 1 && (
                            <div className="panel-caption">Linked from {machine.reportingHosts} source records</div>
                          )}
                        </td>
                        <td className="mono">{machine.version ?? 'Unknown'}</td>
                        <td>{machine.sources.map(sourceLabel).join(', ') || '—'}</td>
                        <td>{machine.openFindings.toLocaleString()}</td>
                        <td>{machine.lastObservedAt ? new Date(machine.lastObservedAt).toLocaleString() : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
          </AsyncSection>
        </section>
      )}
    </InventoryShell>
  );
}
