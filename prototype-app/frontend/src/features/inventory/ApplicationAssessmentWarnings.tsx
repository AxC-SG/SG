import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';

export function ApplicationAssessmentWarnings({ applicationId, tenantId, revision, running, warningCount }: {
  applicationId: string; tenantId?: string | null; revision: string; running: boolean; warningCount: number;
}) {
  const warnings = useQuery({
    queryKey: ['application-assessment-warnings', tenantId, applicationId, revision],
    queryFn: () => api.getApplicationEvaluationWarnings(applicationId),
    refetchInterval: running ? 3000 : false,
  });
  const rows = warnings.data ?? [];
  const occurrences = rows.reduce((sum, row) => sum + row.occurrences, 0);
  return <section id="application-assessment-warnings" aria-label="Assessment warning details">
    <h4>Assessment warnings</h4>
    {warnings.isPending && <p role="status">Loading affected components…</p>}
    {warnings.isError && <p role="alert">Warning details could not be loaded. <button type="button" className="btn btn-secondary btn-sm" onClick={() => void warnings.refetch()}>Retry warning details</button></p>}
    {warnings.isSuccess && <>
      <p className="panel-caption">{rows.length} grouped warnings · {occurrences} occurrences across BOMs. Matching component identities and warning reasons are grouped; package variants remain separate.</p>
      {occurrences !== warningCount && <p className="panel-caption">The evaluation recorded {warningCount} warnings. Component details reflect current source mappings, which may have changed since evaluation.</p>}
      {!rows.length ? <p>No component warnings are available for the latest evaluations.</p> : <div style={{ overflowX: 'auto' }}>
        <table className="data-table" aria-label="Affected components and warning reasons">
          <thead><tr><th>Component</th><th>Version</th><th>BOM types</th><th>Warning reason</th><th>Occurrences</th></tr></thead>
          <tbody>{rows.map(row => <tr key={`${row.identity}:${row.version}:${row.reasonCode}`}>
            <td>{row.component}<div className="panel-caption mono" style={{ overflowWrap: 'anywhere', maxWidth: 420 }}>{row.identity}</div></td>
            <td>{row.version ?? '—'}</td>
            <td>{row.bomTypes.map(type => type === 'AI_BOM' ? 'AI BOM' : type).join(', ')}</td>
            <td>{row.reason}</td><td>{row.occurrences}</td>
          </tr>)}</tbody>
        </table>
      </div>}
    </>}
  </section>;
}
