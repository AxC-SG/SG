import { useQuery } from '@tanstack/react-query';
import { canonicalAssetsApi } from './api';
import type { CanonicalReader, CanonicalReaders } from './types';

export const READERS_QUERY_KEY = ['inventory', 'canonical-asset', 'readers'];

/**
 * The tenant's reader switches (§10.3). A failed read leaves every reader off, so a screen falls back to its per-source
 * view rather than guessing.
 */
export function useCanonicalReaders() {
  return useQuery({ queryKey: READERS_QUERY_KEY, queryFn: () => canonicalAssetsApi.readers(), staleTime: 60_000 });
}

export function readerEnabled(readers: CanonicalReaders | undefined, reader: CanonicalReader): boolean {
  return Boolean(readers?.[reader]);
}
