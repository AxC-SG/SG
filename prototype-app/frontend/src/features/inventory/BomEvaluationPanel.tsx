import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';

const active = (status?: string) => status === 'QUEUED' || status === 'RUNNING';

/** Shared controls for SBOM, CBOM and AIBOM. Processing activities are not finding counts. */
export function BomEvaluationPanel({ bomId, componentId }: { bomId: string; componentId?: string }) {
  const client = useQueryClient();
  const actor = useActor();
  const canSchedule = !componentId && (hasRole(actor, 'TENANT_ADMIN') || hasRole(actor, 'INVENTORY_ADMIN') || hasRole(actor, 'CREATOR'));
  const [mode, setMode] = React.useState('ALL');
  const [selected, setSelected] = React.useState<string | null>(null);
  const jobs = useQuery({
    queryKey: ['bom-evaluations', bomId, componentId ?? 'BOM'], queryFn: async () => { const rows = await api.listBomEvaluations(bomId); return componentId ? rows.filter(j => j.scope_component_id === componentId) : rows; },
    refetchInterval: query => query.state.data?.some(j => active(j.status)) ? 3000 : false,
  });
  const job = jobs.data?.find(j => j.id === selected) ?? jobs.data?.[0];
  const events = useQuery({
    queryKey: ['bom-evaluation-events', job?.id], queryFn: () => api.getBomEvaluationEvents(job!.id),
    enabled: !!job, refetchInterval: active(job?.status) ? 3000 : false,
  });
  const outcomes = useQuery({
    queryKey: ['bom-evaluation-outcomes', job?.id], queryFn: () => api.getBomEvaluationOutcomes(job!.id),
    enabled: !!job, refetchInterval: active(job?.status) ? 3000 : false,
  });
  const refresh = React.useCallback(async () => {
    await Promise.all([
      client.invalidateQueries({ queryKey: ['bom-evaluations', bomId] }),
      client.invalidateQueries({ queryKey: ['bom-evaluation-events'] }),
      client.invalidateQueries({ queryKey: ['bom-evaluation-outcomes'] }),
      client.invalidateQueries({ queryKey: ['bom-components'] }),
      client.invalidateQueries({ queryKey: ['bom-component-detail'] }),
      client.invalidateQueries({ queryKey: ['bom-correlation'] }),
      client.invalidateQueries({ queryKey: ['findings'] }),
      client.invalidateQueries({ queryKey: ['application-risk'] }),
      client.invalidateQueries({ queryKey: ['app-cves'] }),
    ]);
  }, [client, bomId]);
  const start = useMutation({ mutationFn: async () => {
    if (!componentId) return api.startBomEvaluation(bomId, mode);
    const results = await api.startBomEvaluationScope({ scope: 'COMPONENT', targetId: componentId, mode });
    const result = results.find(j => j.bomId === bomId);
    if (!result) throw new Error('No active BOM scope was found for this component.');
    return result;
  }, onSuccess: async result => { setSelected(result.id); await refresh(); } });
  const control = useMutation({ mutationFn: (action: 'cancel' | 'retry') => action === 'cancel' ? api.cancelBomEvaluation(job!.id) : api.retryBomEvaluation(job!.id), onSuccess: refresh });
  const schedule = useQuery({ queryKey: ['bom-evaluation-schedule', bomId], queryFn: () => api.getBomEvaluationSchedule(bomId), enabled: canSchedule });
  const [scheduleDraft, setScheduleDraft] = React.useState<{ hours: number; enabled: boolean } | null>(null);
  const hours = scheduleDraft?.hours ?? schedule.data?.interval_hours ?? 24;
  const enabled = scheduleDraft?.enabled ?? schedule.data?.enabled ?? false;
  const save = useMutation({ mutationFn: () => api.saveBomEvaluationSchedule(bomId, { enabled, intervalHours: hours, mode }), onSuccess: () => client.invalidateQueries({ queryKey: ['bom-evaluation-schedule', bomId] }) });
  const previousStatus = React.useRef(job?.status);
  React.useEffect(() => {
    if (active(previousStatus.current) && !active(job?.status)) void refresh();
    previousStatus.current = job?.status;
  }, [job?.status, refresh]); // A completed run refreshes displayed results once, without restarting evaluation.
  const error = start.error ?? control.error ?? save.error;
  const elapsed = job?.started_at ? Math.max(0, Math.floor((new Date(job.completed_at ?? job.updated_at).getTime() - new Date(job.started_at).getTime()) / 1000)) : 0;
  return <section className="panel" aria-label="BOM evaluation" style={{ padding: 20, marginBlock: 16 }}>
    <h3>Correlation and policy evaluation</h3>
    <p>Evaluate stored evidence against published intelligence and current policies. Missing evidence remains unknown; AIBOM declarations do not establish runtime violations.</p>
    <label>Evaluation mode <select value={mode} onChange={e => setMode(e.target.value)}>
      <option value="ALL">Full evaluation</option><option value="UNRESOLVED">Unresolved and changed</option><option value="CHANGED">Changed evidence and intelligence</option>
    </select></label>{' '}
    <button className="btn primary" disabled={start.isPending || jobs.data?.some(j => active(j.status))} onClick={() => start.mutate()}>{start.isPending ? 'Queuing…' : 'Evaluate / Re-evaluate'}</button>
    {error && <p role="alert">{error instanceof Error ? error.message : 'Evaluation action failed.'}</p>}
    {jobs.isError && <AsyncSection state="error" errorMessage="Evaluation history could not be loaded." retryLabel="Retry evaluations" onRetry={() => void jobs.refetch()} retrying={jobs.isFetching} />}
    {jobs.isPending && <p role="status">Loading evaluations…</p>}
    {job && <>
      <label>Evaluation history <select value={job.id} onChange={e => setSelected(e.target.value)}>{jobs.data?.map(j => <option key={j.id} value={j.id}>{new Date(j.created_at).toLocaleString()} · {j.status}</option>)}</select></label>
      <p role="status">{job.status} · {job.phase ?? 'EVALUATION'} · {job.processed} / {job.total} work units · {elapsed}s elapsed · {job.warnings} warnings / evidence gaps</p>
      <p>{job.findings_created ?? 0} findings created · {job.findings_updated ?? 0} findings updated</p>
      <progress aria-label="Evaluation progress" value={job.processed} max={Math.max(1, job.total)} />
      <p>Last checkpoint: {new Date(job.updated_at).toLocaleString()}{elapsed > 0 ? ` · ${(job.processed / elapsed).toFixed(1)} units/s` : ''}</p>
      {active(job.status) && <button disabled={control.isPending} onClick={() => control.mutate('cancel')}>Cancel after current batch</button>}
      {job.status === 'FAILED' && job.failure_code !== 'INPUTS_CHANGED' && <button disabled={control.isPending} onClick={() => control.mutate('retry')}>Retry pending work</button>}
      {outcomes.isError && <p role="alert">Evaluation outcomes could not be loaded.</p>}
      {outcomes.data?.map((o, i) => <p key={i}>{o.unit_kind} · {o.outcome ?? o.status}: {o.count}</p>)}
      <h4>Activities</h4>
      {events.isError && <p role="alert">Evaluation activities could not be loaded.</p>}
      <ol aria-label="Evaluation activities">{events.data?.map(e => <li key={e.id}><time dateTime={e.created_at}>{new Date(e.created_at).toLocaleString()}</time> · <strong>{e.level}</strong> · {e.message}</li>)}</ol>
    </>}
    {canSchedule && <fieldset><legend>Scheduled evaluation</legend>
      {schedule.isError && <p role="alert">Schedule could not be loaded. Retry before changing it.</p>}
      <label><input type="checkbox" checked={enabled} onChange={e => setScheduleDraft({ hours, enabled: e.target.checked })} /> Enable schedule</label>{' '}
      <label>Every <input aria-label="Evaluation interval hours" type="number" min={1} max={8760} value={hours} onChange={e => setScheduleDraft({ enabled, hours: Number(e.target.value) })} /> hours</label>{' '}
      <button disabled={save.isPending || schedule.isPending || schedule.isError || !Number.isInteger(hours) || hours < 1 || hours > 8760} onClick={() => save.mutate()}>Save evaluation schedule</button>
      {save.isSuccess && <p role="status">Evaluation schedule saved.</p>}
    </fieldset>}
  </section>;
}
