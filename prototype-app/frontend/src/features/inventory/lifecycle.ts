import type { BomComponentSummaryItem } from '../../api/client';

/** Column values. EOL and Not EOL come only from endoflife.date; the next four are signals from public package metadata. */
export const LIFECYCLE_VALUES = ['EOL', 'Not EOL', 'Deprecated', 'Archived', 'No recent release', 'Outdated', 'Unknown', 'Not applicable'] as const;
export type LifecycleValue = typeof LIFECYCLE_VALUES[number];

type Signal = NonNullable<BomComponentSummaryItem['packageLifecycle']>['signals'][number];
const SIGNAL_VALUES: Record<Signal, LifecycleValue> = {
  DEPRECATED: 'Deprecated', ARCHIVED: 'Archived', NO_RECENT_RELEASE: 'No recent release', OUTDATED: 'Outdated',
};
// A row can group several versions. Unknown outranks Not EOL, so one supported version never vouches for the others.
const MOST_SERIOUS_FIRST: LifecycleValue[] = ['EOL', 'Deprecated', 'Archived', 'No recent release', 'Outdated', 'Unknown', 'Not EOL', 'Not applicable'];
const VERSIONS_IN_TOOLTIP = 8;

/** One component's value: official data first, then the most serious package signal. */
export function lifecycleValue(item: BomComponentSummaryItem): LifecycleValue {
  if (item.isEol) return 'EOL';
  if (item.ecosystem === 'crypto') return 'Not applicable';
  if (item.eolStatus === 'SUPPORTED') return 'Not EOL';
  const signal = item.packageLifecycle?.signals[0];
  return signal ? SIGNAL_VALUES[signal] : 'Unknown';
}

export function groupLifecycleValue(members: BomComponentSummaryItem[]): LifecycleValue {
  const values = new Set(members.map(lifecycleValue));
  return MOST_SERIOUS_FIRST.find(value => values.has(value)) ?? 'Unknown';
}

export function isOfficialLifecycle(value: LifecycleValue): boolean {
  return value === 'EOL' || value === 'Not EOL';
}

/** Why a component has its value, with its source, dates and every other signal. Plain text only. */
export function lifecycleExplanation(item: BomComponentSummaryItem): string {
  const value = lifecycleValue(item);
  if (value === 'Not applicable') return 'Cryptographic assets have no package lifecycle.';
  const lines: string[] = [];
  if (isOfficialLifecycle(value)) {
    lines.push(value === 'EOL' ? `Official end of life${item.eolDate ? `: ${item.eolDate}` : ''}.`
      : `Not at official end of life${item.eolDate ? `; it ends on ${item.eolDate}` : ', and no end date is announced'}.`);
    const source = item.eolSource;
    lines.push(`Source: endoflife.date${source ? ` (${source.product} ${source.cycle ?? ''}`.trimEnd() + ')' : ''}${source?.checkedAt ? `, checked ${source.checkedAt.slice(0, 10)}` : ''}.`);
  } else {
    lines.push('No official end-of-life data for this version.');
  }
  const data = item.packageLifecycle;
  if (!data) {
    if (value === 'Unknown') lines.push('No public package data is used: this component is not confirmed as a public package, or it has not been checked yet.');
    return lines.join('\n');
  }
  const describe: Record<Signal, string> = {
    DEPRECATED: `Deprecated by its maintainer${data.deprecationMessage ? `: ${data.deprecationMessage}` : '.'}`,
    ARCHIVED: `Archived source repository: ${data.repository ?? 'unknown'}${data.repositoryCheckedAt ? ` (scanned ${data.repositoryCheckedAt})` : ''}.`,
    NO_RECENT_RELEASE: `No recent release: the package's last known release was on ${data.latestReleaseDate}.`,
    OUTDATED: `Outdated: ${data.latestVersion} is a newer major version.`,
  };
  lines.push(...data.signals.map(signal => describe[signal]));
  if (!data.signals.length) lines.push('No deprecation, archived repository, long release gap or newer major version found.');
  lines.push(`Package data: deps.dev${data.checkedAt ? `, checked ${data.checkedAt}` : ''}.${data.signals.length ? ' These signals are not an end-of-life statement.' : ''}`);
  if (data.matchedByVersion) lines.push("Matched by name and version: this component's source is not confirmed, so this describes the public package with the same name and version.");
  return lines.join('\n');
}

/** One entry per version and value, most serious first. */
export function lifecycleVersions(members: BomComponentSummaryItem[]): BomComponentSummaryItem[] {
  const distinct = new Map(members.map(item => [`${item.version ?? ''}|${lifecycleExplanation(item)}`, item]));
  const rank = (item: BomComponentSummaryItem) => MOST_SERIOUS_FIRST.indexOf(lifecycleValue(item));
  return [...distinct.values()].sort((a, b) => rank(a) - rank(b) || (a.version ?? '').localeCompare(b.version ?? '', undefined, { numeric: true }));
}

export function lifecycleTooltip(members: BomComponentSummaryItem[]): string {
  const versions = lifecycleVersions(members);
  if (versions.length === 1) return lifecycleExplanation(versions[0]);
  const shown = versions.slice(0, VERSIONS_IN_TOOLTIP).map(item => `${item.version ?? 'Unversioned'}: ${lifecycleValue(item)}\n${lifecycleExplanation(item)}`);
  const hidden = versions.length - shown.length;
  return [...shown, ...(hidden ? [`${hidden} more. Open the component to see every version.`] : [])].join('\n\n');
}
