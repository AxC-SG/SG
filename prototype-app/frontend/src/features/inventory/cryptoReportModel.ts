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

export type ReportGroup = 'inventory' | 'risk' | 'detail';
/** `components` are the declarations a row stands for, so the list it opens holds exactly what the row counts. */
export type ReportRow = BreakdownRow & { components: CryptoReportComponent[] };
export type ReportCard = {
  id: string; group: ReportGroup; title: string; caption: string; emptyText?: string;
  unit: 'application' | 'component'; total: number; rows: ReportRow[];
};
type CardText = Pick<ReportCard, 'id' | 'group' | 'title' | 'caption' | 'emptyText'>;

export const label = (value: string | null | undefined) => value && PQC_STATE_LABELS[value] ? PQC_STATE_LABELS[value]
  : value ? value.replace(/[_-]/g, ' ').toLowerCase().replace(/^./, c => c.toUpperCase()) : 'Not supplied';

const functionLabels: Record<string, string> = FUNCTION_LABELS;
const purposeLabel = (value: string) => value === 'OTHER' ? 'Purpose not stated' : functionLabels[value] ?? label(value);

const ASSET_TYPES: Record<string, string> = {
  ALGORITHM: 'Algorithms', RELATED_CRYPTO_MATERIAL: 'Keys and secrets', CERTIFICATE: 'Certificates', PROTOCOL: 'Protocols', LIBRARY: 'Crypto libraries',
};
const STATE_TONES: Record<string, BreakdownTone> = {
  QUANTUM_VULNERABLE: 'critical', CLASSICALLY_WEAK: 'critical', IN_TRANSITION: 'warning', PQC_READY: 'success',
};
const QUANTUM_CLASSES: Record<string, { label: string; tone: BreakdownTone }> = {
  QUANTUM_VULNERABLE: { label: 'Quantum-vulnerable', tone: 'critical' },
  CLASSICALLY_WEAK: { label: 'Classically weak', tone: 'critical' },
  UNKNOWN: { label: 'Not classified', tone: 'unknown' },
  HYBRID: { label: 'Hybrid', tone: 'success' },
  PQC: { label: 'Post-quantum', tone: 'success' },
  QUANTUM_SAFE_SYMMETRIC: { label: 'Symmetric or hash, quantum-safe', tone: 'success' },
};
export const LIBRARY_STATUSES: Record<string, { label: string; tone: BreakdownTone }> = {
  UPGRADE_NEEDED: { label: 'Upgrade needed', tone: 'critical' },
  UNKNOWN: { label: 'Assessment incomplete', tone: 'unknown' },
  USAGE_ASSESSED: { label: 'Source usage assessed', tone: 'success' },
  OK: { label: 'PQC-capable', tone: 'success' },
  NONE: { label: 'No crypto libraries in the SBOM', tone: 'unknown' },
  NOT_ASSESSED: { label: 'Not assessed', tone: 'unknown' },
};
/** Library coverage of an application; one without an assessment has none stored. */
export const libraryStatusOf = (a: CryptoReportApplication) => a.library_status || 'NOT_ASSESSED';
const EXPIRY_TONES: Record<string, BreakdownTone> = {
  Expired: 'critical', 'Expires in 7 days': 'critical', 'Expires in 30 days': 'warning', '31–60 days': 'warning', '61–90 days': 'warning',
  'Beyond 90 days': 'success', 'Expiry not supplied': 'unknown',
};

/** Shown even at 0, so an empty row says that nothing is about to expire. */
const EXPIRY_ALWAYS_SHOWN = ['Expires in 7 days', 'Expires in 30 days'];

/** Each certificate falls in one range, so "Expires in 30 days" holds days 8 to 30. */
export function expiryBucket(value: string | null | undefined, today: string): string {
  if (!value) return 'Expiry not supplied';
  if (!Number.isFinite(Date.parse(value))) return 'Expiry not supplied';
  const days = Math.floor((Date.parse(value) - Date.parse(today)) / 86400000);
  return days < 0 ? 'Expired' : days <= 7 ? 'Expires in 7 days' : days <= 30 ? 'Expires in 30 days' : days <= 60 ? '31–60 days' : days <= 90 ? '61–90 days' : 'Beyond 90 days';
}

const isKey = (c: CryptoReportComponent) => c.asset_type === 'RELATED_CRYPTO_MATERIAL' && /key/i.test(c.component_type ?? '');
/** A key's stated size or curve, else the one its algorithm fixes (Ed25519, ML-DSA-65). */
const keyStrength = (c: CryptoReportComponent) => c.key_strength ?? (c.key_size ? `${c.key_size} bits` : c.curve || null);
/** Libraries are judged by the library catalog, so they never have a class of their own. */
const classified = (c: CryptoReportComponent) => c.asset_type !== 'LIBRARY';
const needsReplacing = (c: CryptoReportComponent) => c.quantum_class === 'QUANTUM_VULNERABLE' || c.quantum_class === 'CLASSICALLY_WEAK';

export function evidenceGaps(c: CryptoReportComponent): string[] {
  const gaps: string[] = [];
  if (classified(c) && (!c.quantum_class || c.quantum_class === 'UNKNOWN')) gaps.push('Not classified');
  if (!c.source_locations || c.source_locations === '[]' || c.source_locations === 'null') gaps.push('Source location not supplied');
  if (isKey(c) && !keyStrength(c)) gaps.push('Key size or curve not supplied');
  if (c.asset_type === 'RELATED_CRYPTO_MATERIAL' && !c.algorithm_ref && !c.algorithm_name) gaps.push('Key algorithm not supplied');
  return gaps;
}

const applicationCount = (components: CryptoReportComponent[]) => new Set(components.map(c => c.application_id)).size;

/**
 * Cards whose rows open the component list count components; readiness and library coverage open the application list and
 * count applications. A row's number is therefore always the number of entries behind it.
 */
export function buildReportCards(report: CryptoInventoryReport, singleApplication = false): ReportCard[] {
  const today = report.generatedAt.slice(0, 10);
  const { components, applications } = report;

  const byComponent = (card: CardText, members: CryptoReportComponent[], keysOf: (c: CryptoReportComponent) => string[],
    options: { order?: string[]; always?: string[]; describe?: (key: string) => { label: string; tone?: BreakdownTone } } = {}): ReportCard => {
    const groups = new Map<string, CryptoReportComponent[]>();
    for (const member of members) for (const key of keysOf(member)) {
      const group = groups.get(key);
      if (group) group.push(member); else groups.set(key, [member]);
    }
    // With nothing to report on, the card's empty text says so instead.
    if (members.length > 0) for (const key of options.always ?? []) if (!groups.has(key)) groups.set(key, []);
    const rows = [...groups].map(([key, group]): ReportRow => ({ key, ...(options.describe?.(key) ?? { label: key }), components: group,
      count: group.length, applications: singleApplication || group.length === 0 ? undefined : applicationCount(group) }));
    const rank = (key: string) => { const index = options.order?.indexOf(key) ?? -1; return index < 0 ? Number.MAX_SAFE_INTEGER : index; };
    rows.sort((a, b) => (options.order ? rank(a.key) - rank(b.key) : 0) || b.count - a.count || a.label.localeCompare(b.label));
    return { ...card, rows, unit: 'component', total: members.length };
  };

  const byApplication = (card: CardText, keyOf: (a: CryptoReportApplication) => string,
    order: readonly string[], describe: (key: string) => { label: string; tone?: BreakdownTone }): ReportCard => {
    const present = new Set(applications.map(keyOf));
    const keys = [...order.filter(key => present.has(key)), ...[...present].filter(key => !order.includes(key)).sort()];
    return { ...card, unit: 'application', total: applications.length, rows: keys.map(key => (
      { key, ...describe(key), count: applications.filter(a => keyOf(a) === key).length, components: [] })) };
  };

  const cards: ReportCard[] = [
    byComponent({ id: 'assets', group: 'inventory', title: 'Crypto asset types', caption: 'Crypto components by type', emptyText: 'No cryptographic assets declared.' },
      components, c => [c.asset_type], { describe: key => ({ label: ASSET_TYPES[key] ?? label(key) }) }),
    byApplication({ id: 'readiness', group: 'risk', title: 'PQC readiness', caption: 'Applications by latest assessment' },
      a => a.state, PQC_STATE_ORDER, key => ({ label: label(key), tone: STATE_TONES[key] ?? 'unknown' })),
    byApplication({ id: 'libraries', group: 'risk', title: 'Library coverage', caption: 'Applications by PQC support in their libraries' },
      libraryStatusOf, Object.keys(LIBRARY_STATUSES), key => LIBRARY_STATUSES[key] ?? { label: label(key), tone: 'unknown' }),
    byComponent({ id: 'quantum-risk', group: 'risk', title: 'Quantum risk', caption: 'Crypto components by classification', emptyText: 'No cryptography declared.' },
      components.filter(classified), c => [c.quantum_class || 'UNKNOWN'],
      { order: Object.keys(QUANTUM_CLASSES), describe: key => QUANTUM_CLASSES[key] ?? { label: label(key), tone: 'unknown' } }),
    byComponent({ id: 'replace', group: 'risk', title: 'What needs replacing', caption: 'Vulnerable or weak components by purpose',
      emptyText: 'Nothing declared here is quantum-vulnerable or weak.' },
      components.filter(c => classified(c) && needsReplacing(c)), c => [c.crypto_function_class || 'OTHER'],
      { describe: key => ({ label: purposeLabel(key) }) }),
    byComponent({ id: 'families', group: 'detail', title: 'Algorithm families', caption: 'Algorithms, with variants counted together',
      emptyText: 'No algorithms declared.' },
      components.filter(c => c.asset_type === 'ALGORITHM'), c => [c.algorithm_family || c.name]),
    byComponent({ id: 'keys', group: 'detail', title: 'Keys by algorithm and size', caption: 'Declared keys and secrets',
      emptyText: 'No keys or secrets declared.' },
      components.filter(c => c.asset_type === 'RELATED_CRYPTO_MATERIAL'), c => {
        const family = c.algorithm_family || c.algorithm_name;
        const strength = keyStrength(c);
        if (!family) return [`${label(c.component_type)} · algorithm not supplied`];
        if (!strength) return [`${family} · ${isKey(c) ? 'size not supplied' : label(c.component_type)}`];
        // ML-DSA-65 and Ed25519 already name their algorithm.
        return [strength.toLowerCase().includes(family.toLowerCase()) ? strength : `${family} · ${strength}`];
      }),
    byComponent({ id: 'expiry', group: 'detail', title: 'Certificate expiry', caption: 'Declared certificates, each counted once', emptyText: 'No certificates declared.' },
      components.filter(c => c.asset_type === 'CERTIFICATE'), c => [expiryBucket(c.not_after, today)],
      { order: Object.keys(EXPIRY_TONES), always: EXPIRY_ALWAYS_SHOWN, describe: key => ({ label: key, tone: EXPIRY_TONES[key] }) }),
    byComponent({ id: 'gaps', group: 'detail', title: 'Evidence gaps', caption: 'Missing details; gaps can overlap',
      emptyText: 'No evidence gaps.' }, components, evidenceGaps),
  ];
  // Inside one application these two would each be a single full bar that repeats the page header.
  return singleApplication ? cards.filter(card => card.unit !== 'application') : cards;
}
