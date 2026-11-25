import React from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { Dialog } from '../../components/Dialog';
import { subjectErrorText } from './occurrenceErrors';
import type { OccurrenceAssignmentPreview, OccurrenceAssignmentRequest } from './occurrenceTypes';
import { ownershipKeys, useOwnershipTeamsQuery } from './queries';

const MAX_REASON = 500;

function newKey(): string {
  return typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : `k-${Date.now()}-${Math.random()}`;
}

type BaseProps = {
  isOpen: boolean;
  onClose: () => void;
  onAssigned: () => void;
  /** Intro sentence naming what is assigned. */
  intro: React.ReactNode;
  /** What the assignment applies to in the preview lines ("occurrence", "item"). */
  noun: string;
  preview: (teamId: string) => Promise<OccurrenceAssignmentPreview>;
  assign: (body: OccurrenceAssignmentRequest, idempotencyKey: string) => Promise<OccurrenceAssignmentPreview>;
  errorText?: (error: unknown) => string;
  /** Query roots refreshed after a successful assignment. */
  invalidate?: ReadonlyArray<readonly string[]>;
};

/**
 * Team + reason (+ optional expiry) with a preview of the impact before confirm. The endpoint is injected, so the same
 * dialog serves a subject (`/subjects/{type}/{id}`) and an occurrence (`/occurrences/{kind}/{id}`).
 */
function ManualAssignmentForm({ isOpen, onClose, onAssigned, intro, noun, preview: previewCall, assign: assignCall, errorText = subjectErrorText, invalidate = [ownershipKeys.all] }: BaseProps) {
  const client = useQueryClient();
  const teams = useOwnershipTeamsQuery('', 'ACTIVE', isOpen);
  const [teamId, setTeamId] = React.useState('');
  const [reason, setReason] = React.useState('');
  const [expiresAt, setExpiresAt] = React.useState('');
  const [preview, setPreview] = React.useState<OccurrenceAssignmentPreview | null>(null);
  const [key] = React.useState(newKey);

  const run = useMutation({ mutationFn: () => previewCall(teamId), onSuccess: setPreview });
  const assign = useMutation({
    mutationFn: () => assignCall({
      teamId, reason: reason.trim(), expiresAt: expiresAt ? new Date(`${expiresAt}T00:00:00Z`).toISOString() : null,
    }, key),
    onSuccess: () => {
      invalidate.forEach((queryKey) => void client.invalidateQueries({ queryKey: [...queryKey] }));
      onAssigned();
      onClose();
    },
  });
  // The preview depends on the chosen team; changing it asks for a new preview.
  const chooseTeam = (next: string) => { setTeamId(next); setPreview(null); run.reset(); assign.reset(); };
  const reasonOk = reason.trim() !== '' && reason.trim().length <= MAX_REASON;
  const error = assign.isError ? assign.error : run.isError ? run.error : null;

  return (
    <Dialog isOpen={isOpen} title="Assign owner" onClose={onClose} busy={assign.isPending} busyMessage="Assigning the owner…"
      className="confirm-dialog confirm-dialog-content manual-assignment-dialog">
      <p>{intro}</p>
      <label>
        <span>Owner team</span>
        <select value={teamId} onChange={(event) => chooseTeam(event.target.value)}>
          <option value="">Choose a team</option>
          {(teams.data ?? []).map((team) => <option key={team.id} value={team.id}>{team.name}</option>)}
        </select>
      </label>
      <label>
        <span>Reason (required)</span>
        <textarea maxLength={MAX_REASON} value={reason} onChange={(event) => setReason(event.target.value)} />
      </label>
      <label>
        <span>Expires (optional)</span>
        <input type="date" value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} />
      </label>
      {error && <div className="notice error" role="alert">{errorText(error)}</div>}
      {preview && (
        <div className="notice" role="status">
          <strong>Preview</strong>
          <ul>
            <li>{preview.affectedFindings} finding{preview.affectedFindings === 1 ? '' : 's'} on this {noun} would be affected.</li>
            <li>{preview.wouldChange ? `The effective owner of this ${noun} would change.` : `The effective owner of this ${noun} would not change.`}</li>
            {preview.alreadyEffective && <li>This team is already the effective owner.</li>}
            {preview.blockedByDirectClaim && <li>A higher-precedence claim currently sets the owner, so this assignment may not take effect.</li>}
            {preview.conflict && <li>The {noun} currently has a conflict between owners.</li>}
          </ul>
        </div>
      )}
      <div className="button-row">
        <button type="button" className="btn btn-secondary" disabled={assign.isPending} onClick={onClose}>Cancel</button>
        <button type="button" className="btn btn-secondary" disabled={!teamId || !reasonOk || run.isPending || assign.isPending} onClick={() => run.mutate()}>
          {run.isPending ? 'Previewing…' : 'Preview'}
        </button>
        <button type="button" className="btn btn-primary" disabled={!preview || preview.alreadyEffective || assign.isPending} onClick={() => assign.mutate()}>
          {assign.isPending ? 'Assigning…' : 'Confirm assignment'}
        </button>
      </div>
    </Dialog>
  );
}

export function ManualAssignmentDialogBase(props: BaseProps) {
  // Every opening and every completed assignment starts a fresh form: new idempotency key, no stale team, reason or preview.
  const [session, setSession] = React.useState(0);
  const [wasOpen, setWasOpen] = React.useState(props.isOpen);
  if (props.isOpen !== wasOpen) {
    setWasOpen(props.isOpen);
    if (props.isOpen) setSession((value) => value + 1);
  }
  const onAssigned = () => { setSession((value) => value + 1); props.onAssigned(); };
  return <ManualAssignmentForm key={session} {...props} onAssigned={onAssigned} />;
}

/** Assigns an owner team to any ownership subject (asset, CVE investigation, AI asset...) through the subject endpoints. */
export function ManualAssignmentDialog({ subjectType, subjectId, open, onClose, onAssigned }: {
  subjectType: string; subjectId: string; open: boolean; onClose: () => void; onAssigned: () => void;
}) {
  return (
    <ManualAssignmentDialogBase
      isOpen={open} onClose={onClose} onAssigned={onAssigned} noun="item"
      intro="Assign an owner team to this item. The reason is recorded with the assignment."
      preview={(teamId) => api.previewSubjectManualAssignment(subjectType, subjectId, teamId)}
      assign={(body, idempotencyKey) => api.createSubjectManualAssignment(subjectType, subjectId, body, idempotencyKey)}
    />
  );
}
