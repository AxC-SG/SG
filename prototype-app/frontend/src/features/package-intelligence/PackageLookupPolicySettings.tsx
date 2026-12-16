import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { packageIntelligence, type PackagePolicy } from './api';

export function PackageLookupPolicySettings() {
  const actor = useActor();
  const canManage = hasRole(actor, 'TENANT_ADMIN') || hasRole(actor, 'CREATOR');
  const query = useQuery({ queryKey: ['package-lookup-policy', actor?.tenantId], queryFn: packageIntelligence.policy, enabled: canManage });
  const [draft, setDraft] = useState<{ tenantId: string | null | undefined; policy: PackagePolicy } | null>(null);
  const cache = useQueryClient();
  const policy = draft?.tenantId === actor?.tenantId ? draft?.policy ?? query.data : query.data;
  const save = useMutation({ mutationFn: () => packageIntelligence.savePolicy(policy!), onSuccess: result => {
    setDraft({ tenantId: actor?.tenantId, policy: result });void cache.invalidateQueries({ queryKey: ['package-intelligence', actor?.tenantId] });
    void cache.invalidateQueries({ queryKey: ['package-lookup-policy', actor?.tenantId] });
  } });
  if (!canManage) return <p className="notice">Tenant administrator access is required to manage package enrichment settings.</p>;
  return <section className="panel"><div className="panel-header"><h3>External package lookup</h3><p className="panel-caption">Tenant integration settings for deps.dev package enrichment.</p></div><div className="form-grid">
    <p>Automatically enrich packages with matching public-registry download provenance in active BOMs. Private, forked and ambiguous sources stay excluded. No per-package list is required.</p>
    {query.isError ? <p role="alert">Could not load lookup policy.</p> : null}
    {policy ? <>
      <label className="form-field"><input type="checkbox" checked={policy.enabled} onChange={event => setDraft({ tenantId: actor?.tenantId, policy: { ...policy, enabled: event.target.checked } })} /> Allow external package lookup</label>
      <label className="form-field"><span><input type="checkbox" checked={policy.automaticPublic ?? false} onChange={event => setDraft({ tenantId: actor?.tenantId, policy: { ...policy, automaticPublic: event.target.checked } })} /> Automatically identify eligible public packages</span></label>
      <p className="panel-caption">Supports npm, Maven Central and crates.io distribution evidence. Missing provenance remains excluded; registry-shaped names alone are not sufficient.</p>
      <label className="form-field">Excluded packages<textarea className="filter-input" value={(policy.excludedPurlPrefixes ?? []).join('\n')} placeholder="pkg:npm/%40company/" onChange={event => setDraft({ tenantId: actor?.tenantId, policy: { ...policy, excludedPurlPrefixes: event.target.value.split('\n').map(value => value.trim()).filter(Boolean) } })} /></label>
      <p className="panel-caption">Optional package or namespace prefixes, one per line: end in @ for a package or / for a namespace. Exclusions override automatic eligibility and existing approvals.</p>
      <details><summary>Advanced exceptions</summary>
      <label className="form-field">Manually approved public packages<textarea className="filter-input" value={policy.publicPurlPrefixes.join('\n')} placeholder="pkg:npm/react@" onChange={event => setDraft({ tenantId: actor?.tenantId, policy: { ...policy, publicPurlPrefixes: event.target.value.split('\n').filter(Boolean) } })} /></label>
      <p className="panel-caption">Use only for public packages whose provenance cannot be resolved. Private or fork indicators still block lookup.</p></details>
      <button className="btn btn-secondary" type="button" disabled={save.isPending || query.isFetching} onClick={() => save.mutate()}>Save lookup policy</button>
      {save.isError ? <p role="alert">Could not save policy: {save.error.message}</p> : null}
      {save.isSuccess ? <p role="status">Lookup policy saved.</p> : null}
    </> : <p role="status">Loading lookup policy…</p>}
  </div></section>;
}
