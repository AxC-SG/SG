import { useQuery } from '@tanstack/react-query';
import { Link, useLocation } from 'react-router-dom';
import { api } from '../../api/client';
import { pathForPlatformPolicyDetail } from '../../app/routes';
import { formatLabel } from '../cve-workbench/formatting';
import { PauseCatalog } from '../platform-policies/PauseCatalog';
import { catalogStatus } from './catalogStatus';
import { FrameworkLogos } from './FrameworkLogos';
import { AI_POLICY_PAUSE, policyLastChange } from './policyPause';
import type { AiGridCatalogPolicy } from './types';

const PROVIDERS: Record<string, string> = { AWS: 'AWS', AZURE: 'Azure', MULTI_CLOUD: 'Multi-cloud' };
const providerLabel = (policy: AiGridCatalogPolicy) => PROVIDERS[policy.provider] ?? policy.provider;

function controlIds(policy: AiGridCatalogPolicy): string[] {
  return Array.from(new Set((policy.frameworkMappings as Array<{ controlId?: string }>).flatMap((mapping) => mapping.controlId ? [mapping.controlId] : [])));
}

/** Resource types without their provider prefix, which the row already shows. No types means the policy is not limited to any. */
function AppliesTo({ policy }: { policy: AiGridCatalogPolicy }) {
  const kinds = policy.nativeKinds.length > 0 ? policy.nativeKinds : policy.artifactTypes;
  const types = kinds.length > 0 ? kinds.map((type) => formatLabel(type.replace(/^(AWS|AZURE)_/, ''))) : ['Any AI resource'];
  return <span title={types.join(', ')}>{types.slice(0, 2).join(', ')}{types.length > 2 ? <small>+{types.length - 2} more</small> : null}</span>;
}

export function PlatformAiPolicyCatalog() {
  const location = useLocation();
  const query = useQuery({ queryKey: [AI_POLICY_PAUSE.queryKey], queryFn: api.listPlatformAiGridPolicies });
  const controls = Array.from(new Set((query.data ?? []).flatMap(controlIds))).sort();
  return (
    <PauseCatalog
      label="AI Policy Catalog"
      caption="Each row shows the live version, or the newest version when none is live."
      searchPlaceholder="Name, ID, provider, or framework control"
      query={query}
      pausable={AI_POLICY_PAUSE}
      statuses={['LIVE', 'PAUSED', 'DRAFT', 'RETIRED']}
      row={(policy) => {
        const status = catalogStatus(policy);
        return {
          paused: policy.paused,
          statuses: status === 'DRAFT' && policy.paused ? ['DRAFT', 'PAUSED'] : [status],
          lastChange: policyLastChange(policy),
          caption: `${policy.policyId} · ${providerLabel(policy)}`,
          searchText: `${providerLabel(policy)} ${controlIds(policy).join(' ')}`,
        };
      }}
      name={(policy) => (
        <Link to={pathForPlatformPolicyDetail(policy.policyId)} state={{ returnTo: `${location.pathname}${location.search}` }}><strong>{policy.name}</strong></Link>
      )}
      filters={[
        { key: 'provider', label: 'Provider', all: 'All providers', options: Object.entries(PROVIDERS).map(([value, label]) => ({ value, label })), matches: (policy, value) => policy.provider === value },
        { key: 'control', label: 'Framework control', all: 'All controls', options: controls.map((value) => ({ value, label: value })), matches: (policy, value) => controlIds(policy).includes(value) },
      ]}
      columns={[
        { header: 'Applies to', cell: (policy) => <AppliesTo policy={policy} /> },
        { header: 'Framework', cell: (policy) => <><FrameworkLogos mappingsJson={JSON.stringify(policy.frameworkMappings)} />{controlIds(policy).length > 0 ? <small>{controlIds(policy).join(', ')}</small> : null}</> },
        { header: 'Version', cell: (policy) => <>{policy.version}<small>{policy.versionCount} version{policy.versionCount === 1 ? '' : 's'}</small></> },
      ]}
    />
  );
}
