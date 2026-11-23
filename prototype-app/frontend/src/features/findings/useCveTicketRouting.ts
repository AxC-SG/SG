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

export function useCveTicketRouting(target: CveTicketTarget, choice: TicketChoice = {}, enabled = true): {
  preview: UseQueryResult<TicketPreview>;
  create: (choice: TicketChoice) => Promise<FindingTicketResponse[]>;
} {
  const request: TicketPreviewRequest = { cveId: target.cveId, componentIds: target.componentIds, ...choice };
  const preview = useQuery({
    queryKey: ['cve-ticket-preview', target.cveId, target.componentIds, choice],
    queryFn: () => api.previewTickets(request),
    enabled,
    staleTime: 0,
    gcTime: 0,
  });
  // Canonical routing sends the preview's hash with the choice; the legacy path sends neither.
  const create = (chosen: TicketChoice) => cveWorkbenchApi.createCveTickets(target.cveId, {
    ...target.base,
    componentIds: target.componentIds,
    ...(preview.data?.canonical ? { routingHash: preview.data.routingHash ?? undefined, ...chosen } : {}),
  });
  return { preview, create };
}
