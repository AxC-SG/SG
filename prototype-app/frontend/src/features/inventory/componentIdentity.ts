import type { BomComponentSummaryItem } from '../../api/client';

/** Versionless package identity. Preserve namespaces, distribution qualifiers and subpaths. */
export function componentIdentity(component: BomComponentSummaryItem): string {
  const purl = component.purl?.trim();
  if (purl?.startsWith('pkg:')) {
    const boundary = purl.search(/[?#]/);
    const coordinate = boundary < 0 ? purl : purl.slice(0, boundary);
    const at = coordinate.lastIndexOf('@');
    const versionless = at > coordinate.lastIndexOf('/') ? coordinate.slice(0, at) : coordinate;
    const suffix = boundary < 0 ? '' : purl.slice(boundary);
    return `${versionless}${suffix}`;
  }
  // Unresolved declarations have no safe cross-application package identity.
  return JSON.stringify([component.ecosystem, component.packageName, component.componentId]);
}

export async function allBomComponents(): Promise<BomComponentSummaryItem[]> {
  const { api } = await import('../../api/client');
  const rows: BomComponentSummaryItem[] = [];
  for (let page = 0; ; page++) {
    const batch = await api.listBomComponents(page, 2000);
    rows.push(...batch);
    if (batch.length < 2000) return rows;
  }
}
