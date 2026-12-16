import { useQueries } from '@tanstack/react-query';
import type { BomComponentDetail } from '../../api/client';
import { useActor } from '../auth/context';
import { packageIntelligence, type PackageEvidence } from '../package-intelligence/api';

export function useComponentEvidence(details: BomComponentDetail[]) {
  const actor = useActor();
  const queries = useQueries({ queries: details.map(detail => ({
    queryKey: ['package-intelligence', actor?.tenantId, 'components', detail.componentId],
    queryFn: () => packageIntelligence.read('components', detail.componentId),
    enabled: !!actor?.tenantId,
    staleTime: 60_000,
    refetchInterval: (query: { state: { data?: PackageEvidence[] } }) => query.state.data?.some(row => row.state === 'PENDING') ? 10000 : false,
  })) });
  return details.map((detail, index) => ({ detail,
    evidence: queries[index].data?.find(row => row.componentId === detail.componentId),
    failed: queries[index].isError,
    pending: queries[index].isPending,
    retry: () => { void queries[index].refetch(); },
  }));
}
