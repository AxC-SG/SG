import { FUNCTION_LABELS, PQC_STATE_LABELS, PQC_STATE_ORDER } from '../cbom/labels';
import type { BreakdownRow, BreakdownTone } from './BreakdownBars';

/** The API leaves out empty fields, so every optional field can be null or missing. */
export type CryptoReportComponent = {
  id: string; application_id: string; application: string; name: string; asset_type: string;
  primitive?: string | null; key_size?: number | null; curve?: string | null; quantum_class?: string | null;
  crypto_function_class?: string | null; not_after?: string | null;
  algorithm_name?: string | null; algorithm_ref?: string | null; component_type?: string | null; source_locations?: string | null;
  source_document?: string | null; library_purl?: string | null; library_version?: string | null;
  algorithm_family?: string | null; key_strength?: string | null;
};
export type CryptoReportApplication = {
  id: string; name: string; state: string; confidence?: number | null; library_status?: string | null;
  blocker_count?: number | null; assessed_at?: string | null;
};
export type CryptoInventoryReport = { generatedAt: string; components: CryptoReportComponent[]; applications: CryptoReportApplication[] };

/** What the declaration cards count. Readiness and library coverage always count applications. */
export type ReportBasis = 'applications' | 'declarations';
/** Kept by the page, so opening a component and coming back returns to the same report. */
export type CryptoReportsView = { expanded: boolean; basis: ReportBasis; selected: { card: string; row: string } | null };
export const INITIAL_REPORTS_VIEW: CryptoReportsView = { expanded: false, basis: 'applications', selected: null };
export type ReportRow = BreakdownRow & { components: CryptoReportComponent[]; applications: CryptoReportApplication[] };
export type ReportCard = {
  id: string; group: 'risk' | 'inventory'; title: string; caption: string; emptyText?: string;
  unit: 'application' | 'declaration'; total: number; rows: ReportRow[];
};

export const label = (value: string | null | undefined) => value && PQC_STATE_LABELS[value] ? PQC_STATE_LABELS[value]
  : value ? value.replace(/[_-]/g, ' ').toLowerCase().replace(/^./, c => c.toUpperCase()) : 'Not supplied';

const functionLabels: Record<string, string> = FUNCTION_LABELS;
export const purposeLabel = (value: string) => value === 'OTHER' ? 'Purpose not stated' : functionLabels[value] ?? label(value);

const ASSET_TYPES: [string, string, string][] = [
  ['ALGORITHM', 'algorithm', 'algorithms'], ['RELATED_CRYPTO_MATERIAL', 'key or secret', 'keys and secrets'],
  ['CERTIFICATE', 'certificate', 'certificates'], ['PROTOCOL', 'protocol', 'protocols'], ['LIBRARY', 'crypto library', 'crypto libraries'],
];
const STATE_TONES: Record<string, BreakdownTone> = {
  QUANTUM_VULNERABLE: 'critical', CLASSICALLY_WEAK: 'critical', IN_TRANSITION: 'warning', PQC_READY: 'success',
};
export const QUANTUM_CLASSES: Record<string, { label: string; tone: BreakdownTone }> = {
  QUANTUM_VULNERABLE: { label: 'Quantum-vulnerable', tone: 'critical' },
  CLASSICALLY_WEAK: { label: 'Classically weak', tone: 'critical' },
  UNKNOWN: { label: 'Not classified', tone: 'unknown' },
  HYBRID: { label: 'Hybrid', tone: 'success' },
  PQC: { label: 'Post-quantum', tone: 'success' },
  QUANTUM_SAFE_SYMMETRIC: { label: 'Symmetric or hash, quantum-safe', tone: 'success' },
};
const LIBRARY_STATUSES: Record<string, { label: string; tone: BreakdownTone }> = {
  UPGRADE_NEEDED: { label: 'Upgrade needed', tone: 'critical' },
  UNKNOWN: { label: 'Assessment incomplete', tone: 'unknown' },
  USAGE_ASSESSED: { label: 'Source usage assessed', tone: 'success' },
  OK: { label: 'PQC-capable', tone: 'success' },
  NONE: { label: 'No crypto libraries in the SBOM', tone: 'unknown' },
  NOT_ASSESSED: { label: 'Not assessed', tone: 'unknown' },
};
const EXPIRY_TONES: Record<string, BreakdownTone> = {
  Expired: 'critical', 'Within 30 days': 'warning', '31–60 days': 'warning', '61–90 days': 'warning',
  'Beyond 90 days': 'success', 'Expiry not supplied': 'unknown',
};

export function expiryBucket(value: string | null | undefined, today: string): string {
  if (!value) return 'Expiry not supplied';
  if (!Number.isFinite(Date.parse(value))) return 'Expiry not supplied';
  const days = (Date.parse(value) - Date.parse(today)) / 86400000;
  return days < 0 ? 'Expired' : days <= 30 ? 'Within 30 days' : days <= 60 ? '31–60 days' : days <= 90 ? '61–90 days' : 'Beyond 90 days';
}

const isKey = (c: CryptoReportComponent) => c.asset_type === 'RELATED_CRYPTO_MATERIAL' && /key/i.test(c.component_type ?? '');
/** A key's stated size or curve, else the one its algorithm fixes (Ed25519, ML-DSA-65). */
export const keyStrength = (c: CryptoReportComponent) => c.key_strength ?? (c.key_size ? `${c.key_size} bits` : c.curve || null);
/** Libraries are judged by the library catalog, so they never have a class of their own. */
const classified = (c: CryptoReportComponent) => c.asset_type !== 'LIBRARY';
export const needsReplacing = (c: CryptoReportComponent) => c.quantum_class === 'QUANTUM_VULNERABLE' || c.quantum_class === 'CLASSICALLY_WEAK';

export function evidenceGaps(c: CryptoReportComponent): string[] {
  const gaps: string[] = [];
  if (classified(c) && (!c.quantum_class || c.quantum_class === 'UNKNOWN')) gaps.push('Not classified');
  if (!c.source_locations || c.source_locations === '[]' || c.source_locations === 'null') gaps.push('Source location not supplied');
  if (isKey(c) && !keyStrength(c)) gaps.push('Key size or curve not supplied');
  if (c.asset_type === 'RELATED_CRYPTO_MATERIAL' && !c.algorithm_ref && !c.algorithm_name) gaps.push('Key algorithm not supplied');
  return gaps;
}

export function nextStep(a: CryptoReportApplication): string {
  if (a.library_status === 'UPGRADE_NEEDED' && ['PQC_READY', 'IN_TRANSITION', 'INSUFFICIENT_EVIDENCE'].includes(a.state)) return 'Upgrade the crypto libraries';
  switch (a.state) {
    case 'QUANTUM_VULNERABLE': return 'Review vulnerable components and migration findings';
    case 'CLASSICALLY_WEAK': return 'Replace the weak algorithms or keys';
    case 'IN_TRANSITION': return 'Finish moving off classical key exchange and signatures';
    case 'PQC_READY': return 'Monitor changes and evidence freshness';
    case 'NO_CRYPTO_EVIDENCE': return 'Upload a CBOM for this application';
    case 'NOT_ASSESSED': return 'Run an assessment';
    default: return 'Review evidence gaps and library coverage';
  }
}

export function assetSummary(report: CryptoInventoryReport) {
  return ASSET_TYPES.map(([type, one, many]) => {
    const components = report.components.filter(c => c.asset_type === type);
    return { type, components, text: `${components.length.toLocaleString()} ${components.length === 1 ? one : many}` };
  }).filter(entry => entry.components.length > 0);
}

export function applicationsOf(report: CryptoInventoryReport, components: CryptoReportComponent[]): CryptoReportApplication[] {
  const ids = new Set(components.map(c => c.application_id));
  return report.applications.filter(a => ids.has(a.id));
}

export function buildReportCards(report: CryptoInventoryReport, basis: ReportBasis, singleApplication = false): ReportCard[] {
  const today = report.generatedAt.slice(0, 10);
  const { components, applications } = report;

  const declarations = (card: Pick<ReportCard, 'id' | 'group' | 'title' | 'caption' | 'emptyText'>, members: CryptoReportComponent[],
    keysOf: (c: CryptoReportComponent) => string[], options: { order?: string[]; describe?: (key: string) => { label: string; tone?: BreakdownTone } } = {}): ReportCard => {
    const groups = new Map<string, CryptoReportComponent[]>();
    for (const member of members) for (const key of keysOf(member)) {
      const group = groups.get(key);
      if (group) group.push(member); else groups.set(key, [member]);
    }
    const rows = [...groups].map(([key, group]): ReportRow => {
      const affected = applicationsOf(report, group);
      return { key, ...(options.describe?.(key) ?? { label: key }), components: group, applications: affected,
        count: basis === 'applications' ? affected.length : group.length };
    });
    const rank = (key: string) => { const index = options.order?.indexOf(key) ?? -1; return index < 0 ? Number.MAX_SAFE_INTEGER : index; };
    rows.sort((a, b) => (options.order ? rank(a.key) - rank(b.key) : 0) || b.count - a.count
      || b.components.length - a.components.length || a.label.localeCompare(b.label));
    return { ...card, rows, unit: basis === 'applications' ? 'application' : 'declaration',
      total: basis === 'applications' ? applications.length : members.length };
  };

  const byApplication = (card: Pick<ReportCard, 'id' | 'group' | 'title' | 'caption'>, keyOf: (a: CryptoReportApplication) => string,
    order: readonly string[], describe: (key: string) => { label: string; tone?: BreakdownTone }): ReportCard => {
    const present = new Set(applications.map(keyOf));
    const keys = [...order.filter(key => present.has(key)), ...[...present].filter(key => !order.includes(key)).sort()];
    return { ...card, unit: 'application', total: applications.length, rows: keys.map(key => {
      const members = applications.filter(a => keyOf(a) === key);
      const ids = new Set(members.map(a => a.id));
      return { key, ...describe(key), count: members.length, applications: members, components: components.filter(c => ids.has(c.application_id)) };
    }) };
  };

  const cards: ReportCard[] = [
    byApplication({ id: 'readiness', group: 'risk', title: 'PQC readiness', caption: 'Latest stored assessment of each application.' },
      a => a.state, PQC_STATE_ORDER, key => ({ label: label(key), tone: STATE_TONES[key] ?? 'unknown' })),
    declarations({ id: 'quantum-risk', group: 'risk', title: 'Quantum risk', caption: 'Declared cryptography by classification.' },
      components.filter(classified), c => [c.quantum_class || 'UNKNOWN'],
      { order: Object.keys(QUANTUM_CLASSES), describe: key => QUANTUM_CLASSES[key] ?? { label: label(key), tone: 'unknown' } }),
    declarations({ id: 'replace', group: 'risk', title: 'What needs replacing', caption: 'Vulnerable or weak cryptography by purpose.',
      emptyText: 'Nothing declared here is quantum-vulnerable or weak.' },
      components.filter(c => classified(c) && needsReplacing(c)), c => [c.crypto_function_class || 'OTHER'],
      { describe: key => ({ label: purposeLabel(key) }) }),
    byApplication({ id: 'libraries', group: 'risk', title: 'Library coverage', caption: 'Whether crypto libraries support PQC.' },
      a => a.library_status || 'NOT_ASSESSED', Object.keys(LIBRARY_STATUSES), key => LIBRARY_STATUSES[key] ?? { label: label(key), tone: 'unknown' }),
    declarations({ id: 'families', group: 'inventory', title: 'Algorithm families', caption: 'Variants of an algorithm are counted together.',
      emptyText: 'No algorithms declared.' },
      components.filter(c => c.asset_type === 'ALGORITHM'), c => [c.algorithm_family || c.name]),
    declarations({ id: 'keys', group: 'inventory', title: 'Keys by algorithm and size', caption: 'Declared keys and secrets.',
      emptyText: 'No keys or secrets declared.' },
      components.filter(c => c.asset_type === 'RELATED_CRYPTO_MATERIAL'), c => {
        const family = c.algorithm_family || c.algorithm_name;
        const strength = keyStrength(c);
        if (!family) return [`${label(c.component_type)} · algorithm not supplied`];
        if (!strength) return [`${family} · ${isKey(c) ? 'size not supplied' : label(c.component_type)}`];
        // ML-DSA-65 and Ed25519 already name their algorithm.
        return [strength.toLowerCase().includes(family.toLowerCase()) ? strength : `${family} · ${strength}`];
      }),
    declarations({ id: 'expiry', group: 'inventory', title: 'Certificate expiry', caption: 'Declared certificates by time left.', emptyText: 'No certificates declared.' },
      components.filter(c => c.asset_type === 'CERTIFICATE'), c => [expiryBucket(c.not_after, today)],
      { order: Object.keys(EXPIRY_TONES), describe: key => ({ label: key, tone: EXPIRY_TONES[key] }) }),
    declarations({ id: 'gaps', group: 'inventory', title: 'Evidence gaps', caption: 'Missing details. Gaps can overlap.',
      emptyText: 'No evidence gaps.' }, components, evidenceGaps),
  ];
  // Inside one application these two would each be a single full bar that repeats the page header.
  return singleApplication ? cards.filter(card => card.id !== 'readiness' && card.id !== 'libraries') : cards;
}
