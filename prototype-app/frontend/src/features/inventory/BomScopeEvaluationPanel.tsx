import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';

export function BomScopeEvaluationPanel({ onViewBom }: { onViewBom: (id: string) => void }) {
  const client=useQueryClient();
  const [expanded,setExpanded]=React.useState(false);
  const [scope,setScope]=React.useState('TENANT');
  const [targetId,setTarget]=React.useState('');
  const [mode,setMode]=React.useState('ALL');
  const payload={ scope,targetId: scope==='APPLICATION'?targetId:undefined,mode };
  const applications=useQuery({queryKey:['bom-evaluation-applications'],queryFn:api.listBomEvaluationApplications,enabled:expanded&&scope==='APPLICATION'});
  const preview=useMutation({ mutationFn: () => api.previewBomEvaluationScope(payload) });
  const start=useMutation({ mutationFn: () => api.startBomEvaluationScope(payload),onSuccess: () => client.invalidateQueries({queryKey:['bom-evaluations-recent']}) });
  const jobs=useQuery({queryKey:['bom-evaluations-recent'],queryFn:api.recentBomEvaluations,enabled:expanded,refetchInterval:q=>q.state.data?.some(j=>['RUNNING','QUEUED'].includes(j.status))?3000:false});
  const change=()=>{preview.reset();start.reset();};
  return <details onToggle={event=>setExpanded(event.currentTarget.open)} className="panel" style={{padding:16,marginBlock:12}}><summary>Evaluate BOM inventory and view activities</summary>
    <p>Choose a scope, preview its document count, then queue evaluation. Runs are serialized per document. Scopes above 100 active documents must be narrowed.</p>
    <label>Evaluation scope <select disabled={preview.isPending || start.isPending} value={scope} onChange={e=>{setScope(e.target.value);change();}}><option value="TENANT">Tenant inventory</option><option value="APPLICATION">Application</option></select></label>{' '}
    {scope==='APPLICATION' && <label>Application <select disabled={preview.isPending || start.isPending} value={targetId} onChange={e=>{setTarget(e.target.value);change();}}><option value="">Select application</option>{applications.data?.map(a=><option key={a.id} value={a.id}>{a.name}</option>)}</select></label>}{' '}
    <label>Scope evaluation mode <select disabled={preview.isPending || start.isPending} value={mode} onChange={e=>{setMode(e.target.value);change();}}><option value="ALL">Full evaluation</option><option value="UNRESOLVED">Unresolved and changed</option><option value="CHANGED">Changed evidence and intelligence</option></select></label>{' '}
    <button disabled={preview.isPending || (scope==='APPLICATION'&&!targetId)} onClick={()=>preview.mutate()}>Preview evaluation scope</button>{' '}
    {preview.data && <><p>{preview.data.bomCount} active BOMs · approximately {preview.data.componentCount} document entries. Missing identities remain evidence gaps.</p><button disabled={start.isPending || preview.data.bomCount===0} onClick={()=>start.mutate()}>Queue selected scope</button></>}
    {(preview.error || start.error) && <p role="alert">{(preview.error ?? start.error) instanceof Error ? ((preview.error ?? start.error) as Error).message : 'Scope evaluation failed.'}</p>}
    {start.data && <p role="status">{start.data.length} evaluations queued or already active.</p>}
    {jobs.isError && <p role="alert">Recent evaluations could not be loaded.</p>}
    <ul>{jobs.data?.map(j=><li key={j.id}>{j.status} · {j.processed}/{j.total} · {new Date(j.updated_at).toLocaleString()} <button onClick={()=>onViewBom(j.bom_id)}>View evaluation history</button></li>)}</ul>
  </details>;
}
