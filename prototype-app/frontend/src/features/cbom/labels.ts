/** Presentation helpers for CBOM visibility. Pure; no data access. */
import type { CbomCryptoFunctionClass, CryptoLibraryOverrideStatus } from '../../api/client';

export function titleCase(value: string | null | undefined): string {
  if (!value) return '—';
  const words = value.toLowerCase().replace(/_/g, ' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function severityBadgeClass(severity: string | null | undefined): string {
  const value = (severity ?? '').toLowerCase();
  return ['critical', 'high', 'medium', 'low'].includes(value) ? `status-badge--${value}` : 'status-badge--info';
}

export function percent(value: number | null | undefined): string {
  return value == null ? '—' : `${Math.round(value * 100)}%`;
}

/** Diff outcome copy. Remediation, omission, withdrawal and accepted risk must never read alike. */
export const FINDING_OUTCOMES: Record<string, { label: string; description: string }> = {
  REMEDIATED: { label: 'Remediated', description: 'The component is still declared and the unsafe condition is gone.' },
  NOT_OBSERVED: { label: 'Not observed', description: 'The new document omitted the component; this is not proof of remediation.' },
  WITHDRAWN: { label: 'Withdrawn', description: 'The source evidence was superseded or deleted.' },
  ACCEPTED_RISK: { label: 'Accepted risk', description: 'The condition remains under a valid suppression.' },
  PERSISTING: { label: 'Still open', description: 'The condition is present in both documents.' },
  INTRODUCED: { label: 'Introduced', description: 'The condition is new in this document.' },
  RULE_OFF: { label: 'Rule switched off', description: 'The rule did not check the new document; this is not proof of remediation.' },
  AMBIGUOUS: { label: 'Ambiguous match', description: 'The component identity matched more than one asset, so no outcome is guessed.' },
};

export const COMPONENT_CHANGES: Record<string, string> = {
  ADDED: 'Added',
  NOT_OBSERVED: 'Not observed',
  CHANGED: 'Changed',
};

/** Claim assurance (how strongly a claim is verified) is distinct from evidence presence. */
export function assuranceLabel(level: string): string {
  return `Assurance: ${titleCase(level)}`;
}

export function presenceLabel(state: string | null | undefined): string {
  return `Evidence: ${titleCase(state)}`;
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

/** A calendar day without a time, for dates that have none; the day never shifts with the reader's time zone. */
export function formatDay(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' });
}

export function newIdempotencyKey(prefix: string): string {
  const random = typeof crypto !== 'undefined' && 'randomUUID' in crypto
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  return `${prefix}-${random}`;
}

/** Application PQC readiness copy. The state is always shown as text beside its dot, never colour alone. */
export const PQC_STATE_LABELS: Record<string, string> = {
  QUANTUM_VULNERABLE: 'Quantum-vulnerable',
  CLASSICALLY_WEAK: 'Classically weak',
  IN_TRANSITION: 'In transition',
  PQC_READY: 'PQC-ready',
  INSUFFICIENT_EVIDENCE: 'Insufficient evidence',
  NO_CRYPTO_EVIDENCE: 'No crypto evidence',
};

export const PQC_STATE_ORDER = ['QUANTUM_VULNERABLE', 'CLASSICALLY_WEAK', 'NO_CRYPTO_EVIDENCE', 'INSUFFICIENT_EVIDENCE', 'IN_TRANSITION', 'PQC_READY'] as const;

export const NO_EVIDENCE_REASONS: Record<string, string> = {
  NO_CBOM: 'No CBOM has been ingested for this application.',
  CRYPTO_LIBRARIES_WITHOUT_CBOM: 'Its SBOM lists cryptographic libraries, but no CBOM describes how they are used.',
};

export const BLOCKER_LABELS: Record<string, string> = {
  VULNERABLE_KEY_ESTABLISHMENT: 'Quantum-vulnerable key establishment',
  VULNERABLE_SIGNATURE: 'Quantum-vulnerable signatures',
  WEAK_ALGORITHM: 'Classically weak algorithm',
  LIBRARY_UPGRADE_NEEDED: 'Library upgrade needed',
  LIBRARY_VERSION_UNKNOWN: 'Library version unknown',
  UNASSESSED_CRYPTO_LIBRARY: 'Unassessed cryptographic library',
  LIBRARY_FUNCTION_NOT_SUPPORTED: 'Library support not confirmed for a use',
  STALE_EVIDENCE: 'Stale evidence',
  UNKNOWN_CRYPTO_CLASSIFICATIONS: 'Unknown crypto classifications',
  EMPTY_CRYPTO_EVIDENCE: 'Empty crypto evidence',
  CAPABILITY_ONLY_EVIDENCE: 'Library capability only',
  EVIDENCE_AGE_UNKNOWN: 'Evidence age unknown',
  INCOMPLETE_LIBRARY_COVERAGE: 'Incomplete library coverage',
  LIBRARY_COVERAGE_UNKNOWN: 'Library coverage not known',
  PRE_STANDARD_PQC: 'Pre-standard post-quantum algorithm',
  ALGORITHM_NOT_ACCEPTED: 'Algorithm not accepted by the profile',
  ALGORITHM_ELIGIBILITY_UNKNOWN: 'Not enough detail to check the profile',
  CONFLICTING_ALGORITHM_EVIDENCE: 'Contradicting algorithm evidence',
  PROTOCOL_DETAILS_NOT_CAPTURED: 'Protocol details not captured',
};

export const HNDL_COPY = 'Harvest now, decrypt later: data protected by quantum-vulnerable key establishment must stay secret '
  + 'longer than the profile allows, so traffic recorded today could be decrypted later.';

/** Recommended replacements per function, as stamped on findings by the deadline service. */
export const FUNCTION_REPLACEMENTS: Record<string, string> = {
  KEY_ESTABLISHMENT: 'X25519MLKEM768, then ML-KEM-768',
  ENCRYPTION: 'ML-KEM plus an AEAD cipher',
  SIGNATURE: 'ML-DSA-65 (SLH-DSA for long-lived signing)',
  HASH_MAC: 'SHA-256 or stronger',
  OTHER: '—',
};

export const FUNCTION_LABELS: Record<CbomCryptoFunctionClass, string> = {
  KEY_ESTABLISHMENT: 'Key establishment',
  SIGNATURE: 'Signatures',
  ENCRYPTION: 'Encryption',
  HASH_MAC: 'Hashes and MACs',
  OTHER: 'Other',
};

export const OVERRIDE_LABELS: Record<CryptoLibraryOverrideStatus, string> = {
  PQC_READY: 'PQC-ready (our build)',
  UPGRADE_NEEDED: 'Needs an upgrade',
  NOT_CRYPTO: 'Not a crypto library',
};
