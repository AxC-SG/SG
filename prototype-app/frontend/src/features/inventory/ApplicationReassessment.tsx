import { ApplicationAssessmentWarnings } from './ApplicationAssessmentWarnings';
import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { useActor } from '../auth/context';
import { hasAnyRole } from '../auth/roles';

const active = (status: string) => status === 'QUEUED' || status === 'RUNNING';

/** Uses the durable BOM evaluation queue; no browser-side execution or stored rules. */
export function ApplicationReassessment({ applicationId }: { applicationId: string }) {
  const client = useQueryClient();
  const actor = useActor();
  const canRun = !actor?.platformScope && hasAnyRole(actor, ['SECURITY_ANALYST', 'INVENTORY_ADMIN', 'TENANT_ADMIN', 'CREATOR', 'OPERATOR']);
  const status = useQuery({
    queryKey: ['application-evaluation', actor?.tenantId, applicationId],
    queryFn: () => api.getApplicationEvaluationStatus(applicationId),
    refetchInterval: query => query.state.data?.jobs.some(job => active(job.status)) ? 3000 : 30_000,
  });
  const [showWarnings, setShowWarnings] = React.useState(false);
  const jobs = status.data?.jobs ?? [];
  const running = jobs.some(job => active(job.status));
  const completedSignature = jobs.filter(job => !active(job.status)).map(job => `${job.id}:${job.status}:${job.updated_at}`).join('|');
  const previous = React.useRef<{ applicationId: string; signature: string | null }>({ applicationId, signature: null });
  React.useEffect(() => {
    if (previous.current.applicationId !== applicationId) previous.current = { applicationId, signature: null };
    if (!status.data) return;
    if (previous.current.signature !== null && completedSignature && completedSignature !== previous.current.signature) {
      for (const key of ['application-risk', 'bom-components', 'bom-component-detail', 'bom-correlation', 'findings', 'app-cves', 'cbom', 'application-ai-context']) {
        void client.invalidateQueries({ queryKey: [key] });
      }
    }
    previous.current.signature = completedSignature;
  }, [applicationId, completedSignature, client, status.data]);
  const start = useMutation({
    mutationFn: () => api.startBomEvaluationScope({ scope: 'APPLICATION', targetId: applicationId, mode: 'ALL' }),
    onSuccess: async () => { await status.refetch(); },
  });
  const processed = jobs.reduce((sum, job) => sum + job.processed, 0);
  const total = jobs.reduce((sum, job) => sum + job.total, 0);
  const warnings = jobs.reduce((sum, job) => sum + job.warnings, 0);
  const failed = jobs.filter(job => job.status === 'FAILED' || job.status === 'CANCELLED');
  return <section className="panel" aria-label="Application reassessment" style={{ marginBottom: 20, padding: 16 }}>
    <div style={{ display: 'flex', gap: 16, justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap' }}>
      <div>
        <strong>Application assessment</strong>
        <p className="panel-caption">Re-evaluate active BOM components against current vulnerabilities, policies and rules.</p>
        <p className="panel-caption">Last fully assessed: {status.isPending ? 'Loading…' : status.isError ? 'Unavailable' : status.data?.lastAssessedAt
          ? <time dateTime={status.data.lastAssessedAt} title="Oldest of the latest successful full evaluations across all active BOMs">{new Date(status.data.lastAssessedAt).toLocaleString()}</time>
          : 'Not yet assessed'}</p>
      </div>
      {canRun && <button type="button" className="btn btn-secondary btn-sm"
        disabled={status.isPending || status.isError || running || start.isPending || !status.data?.activeBomCount || status.data.activeBomCount > 100}
        onClick={() => start.mutate()}>{start.isPending ? 'Queuing…' : running ? 'Reassessing…' : 'Reassess application'}</button>}
    </div>
    {status.isError && <div role="alert">Assessment status could not be loaded. <button type="button" className="btn btn-secondary btn-sm" onClick={() => void status.refetch()}>Retry assessment status</button></div>}
    {start.isError && <p role="alert">{start.error instanceof Error ? start.error.message : 'Could not queue reassessment.'}</p>}
    {status.data?.activeBomCount === 0 && <p>No active BOMs are available to reassess.</p>}
    {(status.data?.activeBomCount ?? 0) > 100 && <p>This application exceeds the 100-BOM evaluation limit. Evaluate smaller scopes from BOM inventory.</p>}
    {jobs.length > 0 && <div role="status" aria-live="polite">
      <p>{running ? 'Reassessment in progress' : failed.length ? 'Reassessment needs attention' : 'Latest BOM evaluations completed'} · {jobs.filter(job => job.status === 'SUCCEEDED').length} / {status.data?.activeBomCount} BOMs succeeded · {processed} / {total} work units · <button type="button" className="btn btn-secondary btn-sm" aria-expanded={showWarnings} aria-controls="application-assessment-warnings" onClick={() => setShowWarnings(value => !value)}>{warnings} warnings</button></p>
      {running && total > 0 && <progress aria-label="Application assessment progress" value={processed} max={total} />}
      {running && jobs.filter(job => active(job.status)).map(job => <p className="panel-caption" key={job.id}>{job.status}: {job.phase ?? 'Waiting for worker'}</p>)}
      {failed.length > 0 && <p role="alert">{failed.length} BOM evaluations failed or were cancelled. Previous assessment results are retained. {failed.map(job => job.failure_code).filter(Boolean).join(', ')}</p>}
    </div>}
    {showWarnings && <ApplicationAssessmentWarnings key={applicationId} applicationId={applicationId} tenantId={actor?.tenantId} revision={jobs.map(job => `${job.id}:${job.updated_at}`).join('|')} running={running} warningCount={warnings} />}
  </section>;
}
