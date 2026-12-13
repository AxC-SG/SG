import { act, renderHook } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, expect, it, vi } from 'vitest';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { packageIntelligence, type PackageStatus } from './api';
import { usePackageStatuses } from './usePackageStatuses';

vi.mock('./api', () => ({ packageIntelligence: { statuses: vi.fn() } }));
afterEach(() => { vi.useRealTimers(); vi.resetAllMocks(); });

it('updates pending grid evidence after publication and stops polling when settled', async () => {
  vi.useFakeTimers();
  const pending = { componentId: 'component', state: 'PENDING' } as PackageStatus;
  vi.mocked(packageIntelligence.statuses).mockResolvedValueOnce([pending])
    .mockResolvedValue([{ ...pending, state: 'ENRICHED' }]);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={client}><ActorContextState.Provider value={{ tenantId: 'tenant' } as ActorContext}>{children}</ActorContextState.Provider></QueryClientProvider>
  );
  const hook = renderHook(() => usePackageStatuses(['component'], true), { wrapper });
  await act(async () => { await vi.advanceTimersByTimeAsync(50); });
  expect(hook.result.current.data?.component.state).toBe('PENDING');
  await act(async () => { await vi.advanceTimersByTimeAsync(10050); });
  expect(hook.result.current.data?.component.state).toBe('ENRICHED');
  await act(async () => { await vi.advanceTimersByTimeAsync(30000); });
  expect(packageIntelligence.statuses).toHaveBeenCalledTimes(2);
  hook.unmount(); client.clear();
});
