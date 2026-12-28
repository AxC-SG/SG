import { useQueries } from '@tanstack/react-query';
import { api } from '../../api/client';
import { useActor } from '../auth/context';
import { ComponentSecuritySummary } from '../inventory/ComponentSecuritySummary';
import { FixContextPanel } from '../fix-intelligence/FixContextPanel';
import type { Finding } from './types';

/** Reuse component intelligence for the exact versions/CVEs owned by this finding. */
export function FindingComponentRemediation({ finding, assetId, contextReady = true }: { finding: Finding; assetId?: string | null; contextReady?: boolean }) {
  const actor = useActor();
  const exposures = (finding.exposures ?? []).filter(exposure => exposure.state !== 'CLEARED');
  const ids = [...new Set(exposures.map(exposure => exposure.componentId))].sort();
  const queries = useQueries({ queries: ids.map(id => ({
    queryKey: ['finding-component-intelligence', actor?.tenantId, id],
    queryFn: () => api.getBomComponentDetail(id),
    enabled: !!actor?.tenantId,
    staleTime: 60_000,
  })) });
  const details = queries.flatMap(query => {
    if (!query.data) return [];
    const detail = query.data;
    const cves = new Set(exposures.filter(exposure => exposure.componentId === detail.componentId).map(exposure => exposure.externalId));
    return [{ ...detail, cves: detail.cves.filter(cve => cves.has(cve.externalId)) }];
  });
  return <section className="panel package-security-card fi-context ui2-fix-family" aria-label="Remediation options">
    <h4>Remediation options</h4>
    {queries.some(query => query.isPending) && <p role="status">Loading component recommendations…</p>}
    {queries.some(query => query.isError) && <div className="notice error" role="alert">Some component recommendations could not be loaded. <button type="button" className="btn-link" onClick={() => void Promise.all(queries.filter(query => query.isError).map(query => query.refetch()))}>Retry component recommendations</button></div>}
    {details.length > 0 && <ComponentSecuritySummary details={details} findingsByComponent={new Map(details.map(detail => [detail.componentId, []]))} onReview={() => {}} remediationOnly contentOnly />}
    <FixContextPanel enabled={contextReady} embedded cveIds={[...new Set(exposures.map(exposure => exposure.externalId))]} assetId={assetId ?? details[0]?.assetId} />
    {!exposures.length && <p>No active version/CVE exposures remain in this finding.</p>}
  </section>;
}
