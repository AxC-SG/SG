import { Dialog } from '../../components/Dialog';
import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { packageIntelligence } from './api';

export function PlatformPackageIntelligencePanel() {
  const [open, setOpen] = useState(false);
  const [after, setAfter] = useState<string | undefined>();
  const [selected, setSelected] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  const packages = useQuery({ queryKey: ['platform-packages', after], queryFn: () => packageIntelligence.catalogue(after), enabled: open });
  const history = useQuery({ queryKey: ['platform-package-history', selected], queryFn: () => packageIntelligence.history(selected!), enabled: !!selected });
  const advisoryStaging = useMutation({ mutationFn: packageIntelligence.stageAdvisories });
  const withdrawal = useMutation({ mutationFn: (id: string) => packageIntelligence.withdraw(id), onSuccess: () => { setConfirm(null);void packages.refetch();void status.refetch(); } });
  const status = useQuery({ queryKey: ['platform-package-intelligence'], queryFn: packageIntelligence.health, enabled: open });
  const update = useMutation({ mutationFn: ({ enabled, graph }: { enabled: boolean; graph: boolean }) => packageIntelligence.settings(enabled, graph), onSuccess: () => status.refetch() });
  return <details open={open} onToggle={event => setOpen(event.currentTarget.open)} className="panel">
    <summary>Package intelligence · deps.dev</summary>
    {open ? <>
      <p>Platform-owned public package evidence. Fetch completion does not imply tenant applicability or completed vulnerability evaluation.</p>
      {status.isPending ? <p role="status">Loading package intelligence status…</p> : null}
      {status.isError ? <p role="alert">Could not load provider status.</p> : null}
      {status.data ? <>
        <p>{status.data.installed ? `${status.data.published ?? 0} published package snapshots` : 'Schema installation required'}</p>
        <label><input type="checkbox" checked={status.data.enabled} disabled={!status.data.installed || update.isPending} onChange={event => update.mutate({ enabled: event.target.checked, graph: status.data?.graphEnabled ?? false })} /> Enable provider fetching</label>
        <label><input type="checkbox" checked={status.data.graphEnabled ?? false} disabled={!status.data.installed || update.isPending} onChange={event => update.mutate({ enabled: status.data?.enabled ?? false, graph: event.target.checked })} /> Fetch bounded upstream graphs</label>
        <ul>{status.data.jobs.map(job => <li key={job.state}>{job.state}: {job.count}</li>)}</ul>
      </> : null}
      {packages.data?.length ? <div className="table-scroll"><table className="data-table"><caption>Public package evidence; no tenant usage is shown</caption><thead><tr><th>Package</th><th>Version</th><th>Fetch state</th><th>Publication</th><th>Actions</th></tr></thead>
        <tbody>{packages.data.map(item => <tr key={item.id}><td>{item.system}: {item.name}</td><td>{item.version}</td><td>{item.state ?? 'Unknown'}</td><td>{item.withdrawn ? 'Withdrawn' : item.snapshot_id ? 'Published' : 'Not published'}</td><td>
          <button type="button" className="btn-link" onClick={() => setSelected(item.id)}>Inspect evidence</button>{' '}
          {item.snapshot_id && !item.withdrawn ? <><button type="button" className="btn-link" disabled={advisoryStaging.isPending} onClick={() => advisoryStaging.mutate(item.id)}>Stage advisories for review</button>{' '}<button type="button" className="btn-link" onClick={() => setConfirm(item.id)}>Withdraw evidence</button></> : null}
        </td></tr>)}</tbody></table></div> : null}
      {advisoryStaging.isSuccess ? <p role="status">{advisoryStaging.data.status === 'NO_ADVISORY_DETAILS' ? 'No advisory details available to stage.' : `Advisories staged for existing intelligence review/publication. Run: ${advisoryStaging.data.runId}`}</p> : null}
      {advisoryStaging.isError ? <p role="alert">Could not stage advisory evidence.</p> : null}
      {packages.isError ? <p role="alert">Could not load package catalogue.</p> : null}
      {after ? <button type="button" className="btn btn-secondary" onClick={() => setAfter(undefined)}>First packages</button> : null}
      {packages.data?.length === 25 ? <button type="button" className="btn btn-secondary" onClick={() => setAfter(packages.data?.[24]?.id)}>Next packages</button> : null}
      {selected ? <section aria-label="Published package history"><h4>Evidence history</h4>
        {history.isPending ? <p role="status">Loading evidence history…</p> : null}{history.isError ? <p role="alert">Could not load evidence history.</p> : null}
        {history.data?.map(snapshot => <details key={snapshot.id}><summary>{snapshot.fetched_at} · {snapshot.digest.slice(0, 12)}</summary><pre>{JSON.stringify(snapshot.payload, null, 2)}</pre></details>)}
      </section> : null}
      <Dialog isOpen={!!confirm} title="Withdraw package evidence" onClose={() => setConfirm(null)} busy={withdrawal.isPending}>
        <p>This stops use of this published evidence. Historical snapshots remain available; previous assessment references are retained. Fetch retries cannot republish withdrawn evidence automatically. Advisory observations already published through the vulnerability catalogue retain their separate review and withdrawal lifecycle; findings are not automatically closed.</p>
        <button type="button" className="btn btn-secondary" disabled={withdrawal.isPending} onClick={() => setConfirm(null)}>Cancel</button>
        <button type="button" className="btn btn-primary" disabled={withdrawal.isPending || !confirm} onClick={() => withdrawal.mutate(confirm!)}>Withdraw evidence</button>
        {withdrawal.isError ? <p role="alert">Could not withdraw evidence.</p> : null}
      </Dialog>
      {update.isError ? <p role="alert">Could not save provider settings.</p> : null}
    </> : null}
  </details>;
}
