import { SUPPRESSION_KIND_LABEL, suppressionKind } from './suppressionKind';
import type { Finding, FindingExceptionSummary } from './types';

type BadgeFinding = Pick<Finding, 'status' | 'exceptionType' | 'suppressionReason' | 'suppressedByRuleId'>;

type Props = {
  finding: BadgeFinding;
  /** The summary's state when known: a pending request shows even though the finding is still open. */
  state?: FindingExceptionSummary['exceptionState'];
};

/** One status pill for a finding's exception: its type once suppressed, "requested" while a request is pending. */
export function ExceptionStatusBadge({ finding, state }: Props) {
  if (state === 'REQUESTED' && finding.status !== 'SUPPRESSED') {
    return <span className="status-pill status-investigating">Exception requested</span>;
  }
  if (finding.status !== 'SUPPRESSED') return null;
  const label = SUPPRESSION_KIND_LABEL[suppressionKind(finding)];
  return (
    <span className="status-pill status-suppressed">
      {label}
      {state === 'EXPIRED' ? ' (expired)' : ''}
    </span>
  );
}
