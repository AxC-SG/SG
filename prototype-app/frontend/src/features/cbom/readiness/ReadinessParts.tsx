import type { CbomApplicationDetail, CryptoLibraryStatus, PqcState } from '../../../api/client';
import { HNDL_COPY, NO_EVIDENCE_REASONS, PQC_STATE_LABELS, PQC_STATE_ORDER } from '../labels';

/** Readiness state as a dot plus its label; the dot is hollow when there is no evidence. */
export function PqcStatePill({ state, reason }: { state: PqcState | null | undefined; reason?: string | null }) {
  if (!state) return <span className="panel-caption">Not yet assessed</span>;
  return (
    <span>
      <span className="cbom-pqc-pill">
        <span className={`cbom-pqc-dot cbom-pqc-dot--${state.toLowerCase()}`} aria-hidden="true" />
        {PQC_STATE_LABELS[state] ?? state}
      </span>
      {reason && <span className="panel-caption cbom-pqc-reason">{NO_EVIDENCE_REASONS[reason] ?? reason}</span>}
    </span>
  );
}

export function HndlTag({ exposed }: { exposed: boolean | null | undefined }) {
  if (!exposed) return null;
  return <span className="status-badge status-badge--high" title={HNDL_COPY}>HNDL</span>;
}

const LIBRARY_MARKS: Record<CryptoLibraryStatus, { mark: string; label: string }> = {
  OK: { mark: '✓', label: 'PQC-capable libraries' },
  UPGRADE_NEEDED: { mark: '✗', label: 'Upgrade needed' },
  UNKNOWN: { mark: '?', label: 'Library assessment incomplete' },
  USAGE_ASSESSED: { mark: '✓', label: 'Source usage assessed' },
  NONE: { mark: '—', label: 'No crypto libraries in the SBOM' },
};

export function LibraryStatusCell({ status }: { status: CryptoLibraryStatus | null | undefined }) {
  const entry = LIBRARY_MARKS[status ?? 'NONE'] ?? LIBRARY_MARKS.NONE;
  return <span><span aria-hidden="true">{entry.mark}</span> {entry.label}</span>;
}

/** Confidence with the inputs it weighs; the inputs are listed in the tooltip and to screen readers. */
export function ConfidenceMeter({ confidence, detail }: {
  confidence: number;
  detail?: Pick<CbomApplicationDetail, 'completeness' | 'freshnessDays' | 'coverage'>;
}) {
  const inputs = detail
    ? `Completeness ${detail.completeness}%, evidence ${detail.freshnessDays == null ? 'age unknown' : `${detail.freshnessDays} days old`}, `
      + `library coverage ${detail.coverage}%`
    : undefined;
  return (
    <span title={inputs}>
      {confidence}%
      {inputs && <span className="ui2-sr-only"> ({inputs})</span>}
    </span>
  );
}

export function StaleEvidenceBanner({ freshnessDays, maxAgeDays }: { freshnessDays: number | null; maxAgeDays?: number }) {
  if (freshnessDays == null || maxAgeDays == null || freshnessDays <= maxAgeDays) return null;
  return (
    <div className="notice warning" role="status">
      The newest CBOM is {freshnessDays} days old, beyond the {maxAgeDays}-day evidence age. Readiness may no longer match what runs.
    </div>
  );
}

/** An application without a CBOM: say why, and what to do about it. */
export function NoCryptoEvidenceState({ reason, onUpload }: { reason: string | null; onUpload?: () => void }) {
  return (
    <div className="panel" role="status">
      <h4>No cryptographic evidence</h4>
      <p>{NO_EVIDENCE_REASONS[reason ?? 'NO_CBOM'] ?? NO_EVIDENCE_REASONS.NO_CBOM}</p>
      <p className="panel-caption">
        Upload a CBOM in BOM Management, ask the supplier for one, or push it from CI with an ingest key
        (<code>POST /api/bom/ingest?bomType=CBOM</code>).
      </p>
      {onUpload && <button type="button" className="btn btn-secondary" onClick={onUpload}>Upload CBOM</button>}
    </div>
  );
}

/** Counts per state as a segmented bar; each segment is labelled for screen readers and in its tooltip. */
export function ReadinessBar({ states }: { states: Partial<Record<PqcState, number>> }) {
  const order = PQC_STATE_ORDER;
  const total = order.reduce((sum, state) => sum + (states[state] ?? 0), 0);
  if (total === 0) return null;
  return (
    <div className="cbom-pqc-bar" role="img"
      aria-label={order.map((state) => `${PQC_STATE_LABELS[state]} ${states[state] ?? 0}`).join(', ')}>
      {order.filter((state) => (states[state] ?? 0) > 0).map((state) => (
        <span key={state} className={`cbom-pqc-bar-segment--${state.toLowerCase()}`}
          style={{ flexGrow: states[state] }} title={`${PQC_STATE_LABELS[state]}: ${states[state]}`} />
      ))}
    </div>
  );
}
