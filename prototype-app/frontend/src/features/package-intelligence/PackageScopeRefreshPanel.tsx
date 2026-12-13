import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { packageRefresh } from './api';

export function PackageScopeRefreshPanel({ kind, targetId }: { kind: 'application' | 'host' | 'bom'; targetId: string }) {
  const actor = useActor();
  const [open, setOpen] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useQuery({ queryKey: ['package-refresh', actor?.tenantId, jobId], queryFn: () => packageRefresh.read(jobId!), enabled: !!jobId && open,
    refetchInterval: query => query.state.data?.state === 'QUEUED' || query.state.data?.state === 'SUBMITTING' ? 3000 : false,
  });
  const start = useMutation({ mutationFn: () => packageRefresh.start(kind, targetId), onSuccess: result => setJobId(result.id) });
  const cancel = useMutation({ mutationFn: () => packageRefresh.cancel(jobId!), onSuccess: () => job.refetch() });
  const running = job.data?.state === 'QUEUED' || job.data?.state === 'SUBMITTING';
  const allowed = ['SECURITY_ANALYST', 'INVENTORY_ADMIN', 'TENANT_ADMIN', 'CREATOR', 'OPERATOR'].some(role => hasRole(actor, role));
  return <details className="panel" open={open} onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Refresh package intelligence</summary>
    {open ? <>
      <p>Submit eligible public software packages in this {kind} for enrichment. Lookup policy is checked per component. Existing findings and scores are retained.</p>
      <button type="button" className="btn btn-secondary" disabled={!allowed || start.isPending || running} onClick={() => start.mutate()}>Refresh eligible packages</button>
      {start.isError ? <p role="alert">Could not start refresh: {start.error.message}</p> : null}
      {job.data ? <div role="status"><p>{job.data.state.toLowerCase()} · {job.data.processed}/{job.data.total} requests processed · {job.data.skipped} skipped · {job.data.failed} failed</p>
        <progress value={job.data.processed} max={Math.max(1, job.data.total)} aria-label="Package request submission progress" />
        <p>{job.data.message}</p></div> : null}
      {job.isError ? <p role="alert">Could not read refresh progress. <button className="btn-link" type="button" onClick={() => void job.refetch()}>Retry status</button></p> : null}
      {running ? <button className="btn btn-secondary" type="button" disabled={cancel.isPending} onClick={() => cancel.mutate()}>Cancel remaining submissions</button> : null}
      {cancel.isError ? <p role="alert">Could not cancel remaining submissions.</p> : null}
    </> : null}
  </details>;
}
