import { useQuery } from '@tanstack/react-query';
import type { UseQueryResult } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { BatchOverride, FindingTicketResponse, TicketPreview, TicketPreviewRequest } from '../connect/types';
import { cveWorkbenchApi } from '../cve-workbench/api';
import type { CreateServiceNowIncidentRequest } from '../cve-workbench/types';

export type CveTicketTarget = {
  cveId: string;
  componentIds: string[];
  base: Omit<CreateServiceNowIncidentRequest, 'routingHash'>;
};

export type TicketChoice = {
  selectedAssignmentGroup?: string;
  assignmentGroupOverride?: string;
  overrideReason?: string;
  batchOverrides?: Record<string, BatchOverride>;
};

/** The key a batch override is stored under: `TEAM:<lowercase uuid>`, `UNOWNED` or `CONFLICT`. */
export function batchOverrideKey(bucket: string, teamId: string | null | undefined): string {
  return bucket === 'TEAM' && teamId ? `TEAM:${teamId.toLowerCase()}` : bucket;
}

export function cveTicketPreviewKey(target: CveTicketTarget, choice: TicketChoice) {
  return ['cve-ticket-preview', target.cveId, target.componentIds, choice] as const;
}

export function useCveTicketRouting(target: CveTicketTarget, choice: TicketChoice = {}, enabled = true): {
  preview: UseQueryResult<TicketPreview>;
  create: (choice: TicketChoice) => Promise<FindingTicketResponse[]>;
} {
  const request: TicketPreviewRequest = { cveId: target.cveId, componentIds: target.componentIds, ...choice };
  const preview = useQuery({
    queryKey: cveTicketPreviewKey(target, choice),
    queryFn: () => api.previewTickets(request),
    enabled,
    staleTime: 0,
    gcTime: 0,
  });
  // The preview in the query cache is the one the user last saw and confirmed (a 409's fresh preview is written there),
  // so create always sends its hash. The legacy path sends no hash. The create payload's assets are exactly componentIds.
  const create = (chosen: TicketChoice) => {
    const wanted = new Set(target.componentIds);
    const affectedAssets = target.base.affectedAssets.filter((asset) => wanted.has(asset.componentId));
    const missing = target.componentIds.filter((id) => !affectedAssets.some((asset) => asset.componentId === id));
    if (missing.length > 0) {
      return Promise.reject(new Error(`Ticket details are missing for ${missing.length} selected component${missing.length === 1 ? '' : 's'}.`));
    }
    return cveWorkbenchApi.createCveTickets(target.cveId, {
      ...target.base,
      affectedAssets,
      componentIds: target.componentIds,
      ...(preview.data?.canonical ? { routingHash: preview.data.routingHash ?? undefined, ...chosen } : {}),
    });
  };
  return { preview, create };
}
