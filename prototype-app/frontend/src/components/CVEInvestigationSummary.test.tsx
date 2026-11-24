import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../test/test-utils';
import { cveWorkbenchApi } from '../features/cve-workbench/api';
import { CVEInvestigationSummary, type InvestigationSummaryInput } from './CVEInvestigationSummary';

// Capture the exported Word document's content instead of building a blob.
const exported = vi.hoisted(() => ({ xml: '' }));
vi.mock('docx', async (importOriginal) => {
  const actual = await importOriginal<typeof import('docx')>();
  class CapturingDocument extends actual.Document {
    constructor(options: ConstructorParameters<typeof actual.Document>[0]) {
      super(options);
      exported.xml = JSON.stringify(options.sections);
    }
  }
  return { ...actual, Document: CapturingDocument, Packer: { ...actual.Packer, toBlob: async () => new Blob(['x']) } };
});

const CVE = 'CVE-2026-2001';
const input: InvestigationSummaryInput = {
  summary: { cveId: CVE, title: 'Test CVE', severity: 'HIGH', cvssScore: 8.1, patchAvailable: true, patchVersions: '2.0' },
  investigation: { leadAnalyst: 'analyst' },
  runbookResults: [],
  affectedAssets: [{
    id: 'a-1', hostname: 'web-1', os: 'Linux', environment: 'Production', externalFacing: true, matchedSoftware: [{ software: 'openssl', version: '1.0' }],
  }],
  falsePositiveRows: [],
  eolRows: [],
};

const bucket = (b: string, teamName: string | null, assets: number, openFindings: number) => ({
  bucket: b, teamId: b === 'TEAM' ? `team-${teamName}` : null, teamName, assets, occurrences: assets, openFindings, exceptionStates: {},
});

beforeEach(() => {
  exported.xml = '';
  window.localStorage.clear();
  URL.createObjectURL = vi.fn(() => 'blob:test');
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => vi.restoreAllMocks());

describe('CVEInvestigationSummary', () => {
  it('docxUsesCoverageBuckets', async () => {
    vi.spyOn(cveWorkbenchApi, 'getOwnershipCoverage').mockResolvedValue({
      cveId: CVE, canonical: true, staleCount: 0,
      buckets: [bucket('TEAM', 'Payments', 3, 4), bucket('UNOWNED', null, 2, 2)],
    });
    renderWithProviders(<CVEInvestigationSummary visible input={input} />);
    expect((await screen.findAllByText(/Payments, Unowned/)).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole('button', { name: 'Export Word Doc' }));
    await waitFor(() => expect(exported.xml).not.toBe(''));
    // The owner comes from the coverage buckets, never from hardcoded roles or a per-asset free-text label.
    expect(exported.xml).toContain('Owner Coverage');
    expect(exported.xml).toContain('Payments');
    expect(exported.xml).toContain('Unowned');
    expect(exported.xml).not.toContain('IT Operations');
    expect(exported.xml).not.toContain('Security Operations');
    expect(exported.xml).not.toContain('Network Security');
  });

  it('showsPendingMigrationWhenOwnershipIsNotCanonical', async () => {
    vi.spyOn(cveWorkbenchApi, 'getOwnershipCoverage').mockResolvedValue({
      cveId: CVE, canonical: false, staleCount: 0, buckets: [bucket('PENDING_MIGRATION', 'Legacy Ops', 2, 3)],
    });
    renderWithProviders(<CVEInvestigationSummary visible input={input} />);
    await waitFor(() => expect(cveWorkbenchApi.getOwnershipCoverage).toHaveBeenCalledWith(CVE));
    expect((await screen.findAllByText('Pending migration')).length).toBeGreaterThan(0);
    expect(screen.queryByText('Legacy Ops')).not.toBeInTheDocument();
  });
});
