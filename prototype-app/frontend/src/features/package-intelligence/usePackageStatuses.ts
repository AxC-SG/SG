import { useQuery } from '@tanstack/react-query';
import { useActor } from '../auth/context';
import { packageIntelligence, type PackageStatus } from './api';

/** Bounded database projection requests, never provider lookups per grid row. */
export function usePackageStatuses(ids: string[], enabled: boolean) {
  const actor = useActor();
  return useQuery({ queryKey: ['package-statuses', actor?.tenantId, ids], enabled: enabled && !!actor?.tenantId && ids.length > 0,
    staleTime: 30000,
    refetchInterval: query => enabled && Object.values(query.state.data ?? {}).some(row => row.state === 'PENDING') ? 10000 : false,
    queryFn: async () => {
      const rows: PackageStatus[] = [];
      for (let offset = 0; offset < ids.length; offset += 200) rows.push(...await packageIntelligence.statuses(ids.slice(offset, offset + 200)));
      return Object.fromEntries(rows.map(row => [row.componentId, row]));
    },
  });
}
