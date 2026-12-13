import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';

const STALE_MS = 10 * 60 * 1000;

function percent(value: number): string {
  return `${value.toFixed(1)}%`;
}

/**
 * Operations → Pipeline: how often components identified by package URL and version meet advisory package targets,
 * and how often those findings are closed as false positives, per ecosystem across active tenants. Read on demand
 * (it reads every tenant), so it is not polled with the rest of the pipeline view.
 */
export function EcosystemMatchRatePanel() {
  const query = useQuery({
    queryKey: ['operations', 'ecosystem-match-rates'],
    queryFn: () => api.getEcosystemMatchRates(),
    staleTime: STALE_MS,
    refetchOnWindowFocus: false,
  });
  const report = query.data;
  const state = query.isPending ? 'pending' : query.isError && !report ? 'error'
    : report && report.ecosystems.length === 0 ? 'empty' : 'ready';

  return (
    <section className="panel">
      <div className="panel-header">
        <h3>Package advisory match rate</h3>
        <span className="panel-caption">
          {report ? `${report.tenantsMeasured} tenant${report.tenantsMeasured === 1 ? '' : 's'} measured · ${new Date(report.generatedAt).toLocaleString()}` : 'Correlation effectiveness'}
        </span>
      </div>
      <p className="panel-caption" style={{ margin: '0 0 10px' }}>
        Per ecosystem, across active tenants: components identified by package URL and version, how many met an advisory
        package target, became applicable and became findings, and how many of those findings were closed as false
        positives. Package matches below the automatic-finding confidence floor create findings only for AI software and
        malicious packages; this is the evidence for extending that.
      </p>
      {report && report.tenantsFailed > 0 && (
        <div className="notice warning" role="status">
          {report.tenantsFailed} tenant{report.tenantsFailed === 1 ? '' : 's'} could not be measured; their counts are missing.
        </div>
      )}
      <AsyncSection
        state={state}
        loadingLabel="Measuring match rates across tenants…"
        emptyMessage="No active components with a package URL and version yet."
        errorMessage={`Match rates could not be loaded: ${query.error instanceof Error ? query.error.message : 'unknown error'}`}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
        refreshError={query.isError && report ? 'The latest refresh failed; showing the last loaded counts.' : undefined}
      >
        <div className="ops-table" aria-label="Package advisory match rate by ecosystem">
          <div className="ops-table-header ops-table-row-wide">
            <span>Ecosystem</span>
            <span>Identified</span>
            <span>Matched</span>
            <span>Match rate</span>
            <span>Applicable</span>
            <span>With findings</span>
            <span>Findings</span>
            <span>False positives</span>
          </div>
          {report?.ecosystems.map((row) => (
            <div key={row.ecosystem} className="ops-table-row ops-table-row-wide">
              <span>{row.ecosystem}</span>
              <span>{row.identifiedComponents.toLocaleString()}</span>
              <span>{row.matchedComponents.toLocaleString()}</span>
              <span>{percent(row.matchRatePercent)}</span>
              <span>{row.applicableComponents.toLocaleString()}</span>
              <span>{row.componentsWithFindings.toLocaleString()}</span>
              <span>{row.findings.toLocaleString()}</span>
              <span>{row.falsePositiveFindings.toLocaleString()} ({percent(row.falsePositiveRatePercent)})</span>
            </div>
          ))}
        </div>
      </AsyncSection>
    </section>
  );
}
