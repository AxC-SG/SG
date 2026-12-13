const states: Record<string, string> = {
  ENRICHED: 'status-success', PARTIAL: 'status-warning', STALE: 'status-warning',
  FAILED: 'status-failure', PENDING: 'status-unknown', UNSUPPORTED: 'status-suppressed',
};
export function packageStateClass(state: string): string { return `status-pill ${states[state] ?? 'status-unknown'}`; }
