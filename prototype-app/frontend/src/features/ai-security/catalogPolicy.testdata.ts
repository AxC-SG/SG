import type { AiGridCatalogPolicy } from './types';

export function buildCatalogPolicy(overrides: Partial<AiGridCatalogPolicy> = {}): AiGridCatalogPolicy {
  return {
    policyId: 'AGCF-AGT-003', version: '2.0.0', name: 'Agent has no guardrail', description: 'The agent runs without a guardrail.',
    severity: 'HIGH', lifecycle: 'PUBLISHED', catalogStatus: 'RELEASED', paused: false, provider: 'AWS', evaluationMode: 'ARTIFACT_FACTS',
    controlObjectiveId: 'objective.guardrail', workflowClass: 'POSTURE_FINDING', publishedAt: '2026-12-01T00:00:00Z', artifactTypes: ['AI_AGENT'],
    nativeKinds: ['AWS_BEDROCK_AGENT'], updatedBy: 'catalog', updatedAt: '2026-12-01T00:00:00Z', changeReason: null, versionCount: 2,
    frameworkMappings: [{ framework: 'OWASP_GENAI_LLM_TOP_10', frameworkVersion: '2026', controlId: 'LLM01', mappingType: 'DIRECT' }],
    ...overrides,
  };
}
