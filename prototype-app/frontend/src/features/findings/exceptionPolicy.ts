import { ApiError } from '../../api/client';

/** The server's stable code for a 409 where tenant policy allows the exception only through an approved request. */
export const EXCEPTION_REQUEST_REQUIRED = 'EXCEPTION_REQUEST_REQUIRED';

export const EXCEPTION_REQUEST_REQUIRED_MESSAGE =
  'Tenant policy requires an approved request for this exception. Submit a request for a tenant administrator to review.';

/** True for the policy 409, as opposed to any other conflict or failure. */
export function isExceptionRequestRequired(error: unknown): boolean {
  if (!(error instanceof ApiError) || error.status !== 409) return false;
  const body = error.body;
  return typeof body === 'object' && body !== null && (body as { code?: unknown }).code === EXCEPTION_REQUEST_REQUIRED;
}

/** Error text for a failed exception write: the policy 409 reads as guidance, anything else keeps its own message. */
export function describeExceptionError(error: unknown): string {
  if (isExceptionRequestRequired(error)) {
    return `${EXCEPTION_REQUEST_REQUIRED_MESSAGE} Open a finding to submit the request.`;
  }
  return String(error);
}
