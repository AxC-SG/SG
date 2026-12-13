import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiRequest } from '../../../api/client';
import { readerEnabled, useCanonicalReaders } from './queries';
import type { CanonicalOwner } from './types';

/**
 * With the tenant's OWNERSHIP reader on (decision D-3), the owner of the real host: the member owner won by the
 * highest-priority source. Members keep their own resolved owners, shown elsewhere on host detail.
 */
export function CanonicalOwnerLine({ canonicalAssetId }: { canonicalAssetId: string }): React.ReactElement | null {
  const readersQuery = useCanonicalReaders();
  const enabled = readerEnabled(readersQuery.data, 'OWNERSHIP');
  const ownerQuery = useQuery({
    queryKey: ['inventory', 'canonical-asset', 'owner', canonicalAssetId],
    queryFn: () => apiRequest<CanonicalOwner>(`/inventory/canonical-assets/${encodeURIComponent(canonicalAssetId)}/owner`),
    enabled
  });
  const owner = ownerQuery.data;
  if (!enabled || !owner) return null;
  const text = owner.status === 'OWNED' ? `${owner.teamName ?? 'Owned'} (from ${(owner.sourceKind ?? 'a source').toLowerCase().replace(/_/g, ' ')})`
    : owner.status === 'CONFLICT' ? `Conflict: ${owner.conflictingTeamIds.length} teams claim it at the same priority` : 'Unowned';
  return <p className="panel-caption"><strong>Owner across sources:</strong> {text}</p>;
}
