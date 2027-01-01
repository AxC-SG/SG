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

export async function allBomComponents(applicationId?: string): Promise<BomComponentSummaryItem[]> {
  const { api } = await import('../../api/client');
  return api.listBomComponentSummaries(applicationId);
}

/** One name for a missing ecosystem, so its report row and the list filter select the same components. */
export function ecosystemOf(component: { ecosystem?: string | null }): string {
  return (component.ecosystem || 'other').toLowerCase();
}
