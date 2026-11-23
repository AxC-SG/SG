import React from 'react';
import { api } from '../../api/client';
import { Dialog } from '../../components/Dialog';
import { EXCEPTION_REQUEST_REQUIRED_MESSAGE } from './exceptionPolicy';
import type { ExceptionType } from './types';

type Props = {
  findingId: string;
  type: ExceptionType;
  /** Carried over from the direct attempt the policy refused. */
  initialReason?: string;
  initialExpiry?: string;
  onClose: () => void;
  onSubmitted?: () => void;
};

const TYPE_LABEL: Record<ExceptionType, string> = {
  DEFERRED: 'deferral',
  FALSE_POSITIVE: 'false positive',
  ACCEPTED_RISK: 'accepted risk',
};

/**
 * The request flow for any finding kind: shown when tenant policy refuses a direct exception with the policy 409.
 * A false positive needs no expiry; a deferral and an accepted risk need one. Only an accepted risk needs a compensating control.
 */
export function ExceptionRequestDialog({ findingId, type, initialReason = '', initialExpiry = '', onClose, onSubmitted }: Props) {
  const [reason, setReason] = React.useState(initialReason);
  const [control, setControl] = React.useState('');
  const [expiry, setExpiry] = React.useState(initialExpiry);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const [done, setDone] = React.useState(false);
  const needsExpiry = type !== 'FALSE_POSITIVE';
  const needsControl = type === 'ACCEPTED_RISK';
  const ready = reason.trim() !== '' && (!needsControl || control.trim() !== '') && (!needsExpiry || expiry !== '');

  async function submit() {
    setBusy(true);
    setError('');
    try {
      await api.requestFindingSuppression(findingId, {
        reason: reason.trim(),
        compensatingControl: control.trim() || null,
        proposedSuppressedUntil: expiry ? new Date(expiry).toISOString() : null,
        exceptionType: type,
      });
      setDone(true);
      onSubmitted?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The request could not be submitted.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog isOpen labelledBy="exception-request-title" onClose={onClose} busy={busy}
      busyMessage="Submitting the request… this dialog can be closed when it finishes." className="fd3-modal">
      <div className="fd3-modal-header">
        <span id="exception-request-title">Request exception</span>
        <button type="button" className="fd3-modal-close" aria-label="Close" onClick={onClose} disabled={busy}>✕</button>
      </div>
      <div className="fd3-modal-body">
        {error && <div className="notice error" role="alert" style={{ marginBottom: 12 }}>{error}</div>}
        {done ? (
          <div className="notice success" role="status">Exception request submitted for tenant-admin review.</div>
        ) : (
          <div className="fd3-form">
            <div className="notice" role="status" style={{ marginBottom: 12 }}>{EXCEPTION_REQUEST_REQUIRED_MESSAGE}</div>
            <p className="fd3-form-desc">Request a {TYPE_LABEL[type]} for this finding.</p>
            <div className="fd3-form-row">
              <label htmlFor="exception-request-reason">Reason</label>
              <textarea id="exception-request-reason" className="fd3-form-textarea" rows={3} value={reason}
                onChange={(e) => setReason(e.target.value)} />
            </div>
            <div className="fd3-form-row">
              <label htmlFor="exception-request-control">Compensating control</label>
              <textarea id="exception-request-control" className="fd3-form-textarea" rows={3} value={control}
                onChange={(e) => setControl(e.target.value)}
                placeholder="Describe the control that reduces risk while this exception is in force." />
              <small className="fd3-muted">{needsControl ? 'Required for an accepted risk.' : 'Optional.'}</small>
            </div>
            {needsExpiry && (
              <div className="fd3-form-row">
                <label htmlFor="exception-request-expiry">Expires</label>
                <input id="exception-request-expiry" type="date" className="fd3-form-input" value={expiry}
                  onChange={(e) => setExpiry(e.target.value)} />
              </div>
            )}
          </div>
        )}
      </div>
      <div className="fd3-modal-footer">
        {done
          ? <button type="button" className="btn btn-secondary" onClick={onClose}>Close</button>
          : <>
              <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>Cancel</button>
              <button type="button" className="btn btn-primary" disabled={busy || !ready} onClick={() => void submit()}>
                {busy ? 'Working…' : 'Submit Request'}
              </button>
            </>}
      </div>
    </Dialog>
  );
}
