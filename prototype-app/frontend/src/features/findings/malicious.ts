import type { AiSoftwareClass } from './types';

/** A vulnerability ID is a malicious package when it is an OSV MAL- ID (the backend applies the same rule). */
export function isMaliciousAdvisoryId(id: string | null | undefined): boolean {
  return (id ?? '').trim().toUpperCase().startsWith('MAL-');
}

const AI_SOFTWARE_LABELS: Record<AiSoftwareClass, string> = {
  AI_GATEWAY: 'AI gateway or builder',
  MODEL_SERVING: 'Model serving',
  AI_FRAMEWORK: 'AI framework or SDK',
  VECTOR_DATABASE: 'Vector database',
  MCP: 'MCP server or client',
  CODING_AGENT: 'Coding agent',
};

export function aiSoftwareClassLabel(value: AiSoftwareClass | null | undefined): string | null {
  return value ? AI_SOFTWARE_LABELS[value] ?? null : null;
}
