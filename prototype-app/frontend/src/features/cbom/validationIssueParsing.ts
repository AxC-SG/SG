import { ApiError } from '../../api/client';

export interface ValidationIssue {
  path: string;
  message: string;
}

/** The field-level issues a rejected CBOM carries in its error body, if any. */
export function validationIssuesOf(error: unknown): ValidationIssue[] {
  if (!(error instanceof ApiError) || typeof error.body !== 'object' || error.body === null) return [];
  const issues = (error.body as { issues?: unknown }).issues;
  if (!Array.isArray(issues)) return [];
  return issues.filter((issue): issue is ValidationIssue =>
    typeof issue === 'object' && issue !== null
      && typeof (issue as ValidationIssue).path === 'string' && typeof (issue as ValidationIssue).message === 'string');
}
