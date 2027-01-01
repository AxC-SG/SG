const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

/** The distinct severities in a list, most severe first. */
export function severitiesOf(severities: Array<string | null>): string[] {
  return Array.from(new Set(severities.filter((value): value is string => !!value).map((value) => value.toUpperCase())))
    .sort((left, right) => (SEVERITY_RANK[left] ?? 99) - (SEVERITY_RANK[right] ?? 99));
}
