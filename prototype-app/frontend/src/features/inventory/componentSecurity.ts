import type { BomComponentSummaryItem } from '../../api/client';

/** Shared by counts and drill-downs across SBOM, CBOM and AIBOM rows. */
export function isVulnerableComponent(component: BomComponentSummaryItem): boolean {
  return component.vulnerable ?? ((component.totalCveCount > 0 && component.correlationState !== 'DOCUMENT_LINK') || component.findingCount > 0);
}
