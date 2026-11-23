import React from 'react';
import { Dialog } from '../../components/Dialog';

type Props = {
  /** Called with the trimmed justification; the caller closes the dialog when its write settles. */
  onSubmit: (justification: string) => void;
  onClose: () => void;
  busy?: boolean;
};

/** A false positive always carries a justification (MVP §9.9): there is no default reason. */
export function FalsePositiveDialog({ onSubmit, onClose, busy = false }: Props) {
  const [justification, setJustification] = React.useState('');
  return (
    <Dialog isOpen labelledBy="false-positive-title" onClose={onClose} busy={busy} className="fd3-modal"
      busyMessage="Saving… this dialog can be closed when the request finishes.">
      <div className="fd3-modal-header">
        <span id="false-positive-title">Mark as False Positive</span>
        <button type="button" className="fd3-modal-close" aria-label="Close" onClick={onClose} disabled={busy}>✕</button>
      </div>
      <div className="fd3-modal-body">
        <div className="fd3-form">
          <p className="fd3-form-desc">Mark this finding as a false positive and suppress it.</p>
          <div className="fd3-form-row">
            <label htmlFor="false-positive-justification">Justification</label>
            <textarea id="false-positive-justification" className="fd3-form-textarea" rows={3} value={justification}
              onChange={(e) => setJustification(e.target.value)} placeholder="Why is this a false positive?" />
          </div>
        </div>
      </div>
      <div className="fd3-modal-footer">
        <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>Cancel</button>
        <button type="button" className="btn btn-primary" disabled={busy || !justification.trim()}
          onClick={() => onSubmit(justification.trim())}>{busy ? 'Working…' : 'Mark False Positive'}</button>
      </div>
    </Dialog>
  );
}
