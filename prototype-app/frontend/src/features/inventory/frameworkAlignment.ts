import { useQuery } from '@tanstack/react-query';
import { api, type FrameworkAlignment } from '../../api/client';
import type { BreakdownTone } from './BreakdownBars';

export const FRAMEWORK_ALIGNMENTS: Record<FrameworkAlignment, { label: string; tone: BreakdownTone }> = {
  ALIGNED: { label: 'Aligned', tone: 'success' },
  NOT_ALIGNED: { label: 'Not aligned', tone: 'critical' },
  UNKNOWN: { label: 'Unknown', tone: 'unknown' },
};

/** One framework and one answer, as the Applications list keeps it in the URL. */
export const frameworkFilterKey = (frameworkId: string, result: FrameworkAlignment) => `${frameworkId}:${result}`;

export const useFrameworkCoverage = (enabled = true) =>
  useQuery({ queryKey: ['cbom-framework-coverage'], queryFn: () => api.getCbomFrameworkCoverage(), staleTime: 60_000, enabled });
