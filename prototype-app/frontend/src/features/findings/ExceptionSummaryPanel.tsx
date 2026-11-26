import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { ExceptionStatusBadge } from './ExceptionStatusBadge';
import { SUPPRESSION_KIND_LABEL, hasExpiry, reopenStatus, suppressionKind } from './suppressionKind';
import type { ExceptionTeamRef, Finding, FindingExceptionSummary } from './types';

type PanelFinding = Pick<Finding,
  'status' | 'exceptionType' | 'suppressionReason' | 'suppressedUntil' | 'suppressedByRuleId' | 'suppressedByRuleName'>;

type Props = {
  findingId: string;
  /** What the page already knows; shown while the summary loads and for a viewer who may not read the summary. */
  finding: PanelFinding;
  /** The current owner team and ownership status as the page shows them, until the summary supplies the live ones. */
  currentOwner?: { label: string; status?: string | null } | null;
  /** The summary carries the compensating control, so only roles allowed to run the security workflow load it. */
  canViewDetail: boolean;
  /** The canonical AI target or the component occurrence, shown beside the exception. */
  target?: React.ReactNode;
  /** Reports the summary's exception state (undefined until known) so a page can show request governance. */
  onStateChange?: (state: FindingExceptionSummary['exceptionState'] | undefined) => void;
};

const EMPTY = <span className="fd3-empty">—</span>;

function fmtDate(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="fd3-kv-row">
      <span className="fd3-kv-key">{label}</span>
      <span className="fd3-kv-val">{children}</span>
    </div>
  );
}

function ownerAt(team: ExceptionTeamRef | null | undefined): React.ReactNode {
  if (!team) return <span className="fd3-muted">Not recorded</span>;
  return team.name ?? <span className="fd3-muted">Team removed</span>;
}

/**
 * The exception on a finding, for finding, AI finding and CBOM finding detail: type, state, reason, compensating
 * control, rule and expiry, and three owners kept apart. The current owner can change after the exception; the owner at
 * request and the owner at decision are immutable snapshots, so none of them stands in for another.
 */
export function ExceptionSummaryPanel({ findingId, finding, currentOwner, canViewDetail, target, onStateChange }: Props) {
  const summaryQuery = useQuery({
    queryKey: ['finding-exception', findingId, finding.status, finding.exceptionType ?? null, finding.suppressedUntil ?? null],
    queryFn: () => api.getFindingExceptionSummary(findingId),
    enabled: canViewDetail && Boolean(findingId),
  });
  const summary: FindingExceptionSummary | undefined = summaryQuery.data;
  const suppressed = finding.status === 'SUPPRESSED';
  const state = summary?.exceptionState;
  React.useEffect(() => { onStateChange?.(state); }, [state, onStateChange]);
  // An open finding with nothing pending has no exception to show.
  if (!suppressed && state !== 'REQUESTED') return null;

  const typeSource = { ...finding, exceptionType: summary?.exceptionType ?? finding.exceptionType };
  const kind = suppressionKind(typeSource);
  const reason = summary?.reason ?? finding.suppressionReason;
  const until = summary?.suppressedUntil ?? finding.suppressedUntil;
  const ruleName = summary?.suppressionRuleName ?? finding.suppressedByRuleName;
  const control = summary?.compensatingControl;
  // The summary's live owner wins; the page's own display is the fallback while it loads or for a viewer without it.
  const owner = summary?.currentOwnerTeam
    ? { label: summary.currentOwnerTeam.name ?? 'Unknown team', status: summary.currentOwnershipStatus }
    : currentOwner;

  return (
    <div className="fd3-panel" aria-label="Exception">
      <div className="fd3-panel-title">Exception</div>
      <div className="fd3-panel-body">
        <div className="fd3-kv-table">
          <Row label="Status">
            <ExceptionStatusBadge finding={typeSource} state={state === 'NONE' ? undefined : state} />
          </Row>
          {suppressed && <Row label="Type">{SUPPRESSION_KIND_LABEL[kind]}</Row>}
          {!suppressed && summary?.exceptionType && <Row label="Requested type">{summary.exceptionType.replace(/_/g, ' ').toLowerCase()}</Row>}
          <Row label="Reason">{reason || EMPTY}</Row>
          {(control || kind === 'ACCEPTED_RISK') && <Row label="Compensating control">{control || EMPTY}</Row>}
          {(ruleName || finding.suppressedByRuleId) && <Row label="Suppression rule">{ruleName ?? 'Rule'}</Row>}
          {(suppressed ? hasExpiry(kind) : Boolean(until)) && <Row label="Expires">{fmtDate(until)}</Row>}
          {suppressed && <Row label="Reopening">{reopenStatus(kind, until)}</Row>}
          {owner && (
            <Row label="Current owner">
              {owner.label}
              {owner.status ? <span className="fd3-muted"> · {owner.status}</span> : null}
            </Row>
          )}
          {summary && (
            <>
              <Row label="Owner at request">{ownerAt(summary.ownerTeamAtRequest)}</Row>
              <Row label="Requested by">
                {summary.requestedBy ? `${summary.requestedBy}${summary.requestedAt ? `, ${fmtDate(summary.requestedAt)}` : ''}` : EMPTY}
              </Row>
              <Row label="Owner at decision">{suppressed ? ownerAt(summary.ownerTeamAtDecision) : EMPTY}</Row>
              <Row label="Decided by">
                {suppressed && summary.decidedBy ? `${summary.decidedBy}${summary.decidedAt ? `, ${fmtDate(summary.decidedAt)}` : ''}` : EMPTY}
              </Row>
            </>
          )}
          {target && <Row label="Target">{target}</Row>}
        </div>
        {canViewDetail && summaryQuery.isPending && <AsyncSection state="pending" loadingLabel="Loading exception details…" />}
        {canViewDetail && summaryQuery.isError && (
          <AsyncSection
            state="error"
            errorMessage="Exception details could not be loaded."
            onRetry={() => void summaryQuery.refetch()}
            retrying={summaryQuery.isFetching}
          />
        )}
        {!canViewDetail && <p className="fd3-muted">Requester, approver and compensating control are visible to security analysts and tenant administrators.</p>}
      </div>
    </div>
  );
}
