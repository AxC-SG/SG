import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { CbomComponentDetailPanel } from './CbomComponentDetailPanel';
import type { CbomComponentDetail } from './types';

function detail(assetType: string, name: string, component: Record<string, unknown>, properties: CbomComponentDetail['properties']): CbomComponentDetail {
  return {
    component: { id: 'c-1', name, assetType, riskScore: null, highestSeverity: null, primitive: null, keySize: null, curve: null,
      protocolVersion: null, storageLocation: null, notAfter: null, assetName: 'SGrid', sourceDocument: 'scoutgrid-cbom2.cdx.json',
      ...component } as unknown as CbomComponentDetail['component'],
    properties, provenance: null, claims: [], findings: [], relationships: [],
  };
}

async function overview() {
  const heading = await screen.findByRole('heading', { name: 'Cryptographic properties' });
  return within(heading.closest('section')!);
}

describe('CbomComponentDetailPanel cryptographic properties', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows declared source files and optional line numbers in the evidence view', async () => {
    vi.spyOn(api, 'getCbomComponentDetail').mockResolvedValue(detail('ALGORITHM', 'SHA-256', {}, {
      sourceLocations: [{ location: 'src/Crypto.java', line: 7, offset: 0 }, { location: 'src/Other.java' }],
    }));
    renderWithProviders(<CbomComponentDetailPanel componentId="c-1" onClose={() => undefined} />);
    await screen.findByRole('heading', { name: 'Cryptographic properties' });
    fireEvent.click(screen.getByRole('tab', { name: /Evidence/ }));
    const table = await screen.findByRole('table', { name: 'CBOM source locations' });
    expect(within(table).getByText('src/Crypto.java')).toBeVisible();
    expect(within(table).getByText('7')).toBeVisible();
    expect(within(table).getByText('0')).toBeVisible();
    expect(within(table).getByText('src/Other.java')).toBeVisible();
    expect(within(table).getAllByText('Not supplied').length).toBeGreaterThan(0);
    expect(within(table).queryByRole('link')).not.toBeInTheDocument();
  });

  it('shows what an algorithm declares and hides fields it cannot carry', async () => {
    vi.spyOn(api, 'getCbomComponentDetail').mockResolvedValue(detail('ALGORITHM', 'AES-256-GCM', { primitive: 'ae' }, {
      bomRef: 'crypto/algorithm/aes-256-gcm', parameterSetIdentifier: '256', mode: 'gcm', oid: '2.16.840.1.101.3.4.1.46',
      cryptoFunctions: ['encrypt', 'decrypt', 'tag', 'verify'], classicalSecurityLevel: 256,
      executionEnvironment: 'software-plain-ram', implementationPlatform: 'generic', certificationLevels: ['unknown'],
      cryptoFunctionClass: 'ENCRYPTION', quantumClass: 'QUANTUM_SAFE_SYMMETRIC',
    }));
    renderWithProviders(<CbomComponentDetailPanel componentId="c-1" onClose={() => undefined} />);
    const panel = await overview();
    expect(await screen.findByText('2.16.840.1.101.3.4.1.46')).toBeInTheDocument();
    expect(panel.getByText('gcm')).toBeInTheDocument();
    expect(panel.getByText('encrypt, decrypt, tag, verify')).toBeInTheDocument();
    expect(panel.getByText('256 bits')).toBeInTheDocument();
    expect(panel.getByText('software-plain-ram')).toBeInTheDocument();
    expect(panel.getByText('Quantum safe symmetric')).toBeInTheDocument();
    expect(panel.queryByText('Key size')).not.toBeInTheDocument();
    expect(panel.queryByText('Subject')).not.toBeInTheDocument();
  });

  it('shows key material identifier, size, algorithm and custody', async () => {
    vi.spyOn(api, 'getCbomComponentDetail').mockResolvedValue(detail('RELATED_CRYPTO_MATERIAL', 'Active credential encryption key slot',
      { keySize: 256, storageLocation: 'Deployment secret injection' },
      { bomRef: 'crypto/material/key', componentType: 'secret-key', materialId: 'APP_CREDENTIAL_ENCRYPTION_KEY_ID', format: 'base64',
        algorithmRefName: 'AES-256-GCM' }));
    renderWithProviders(<CbomComponentDetailPanel componentId="c-1" onClose={() => undefined} />);
    const panel = await overview();
    expect(await screen.findByText('APP_CREDENTIAL_ENCRYPTION_KEY_ID')).toBeInTheDocument();
    expect(panel.getByText('256 bits')).toBeInTheDocument();
    expect(panel.getByText('AES-256-GCM')).toBeInTheDocument();
    expect(panel.getByText('Deployment secret injection')).toBeInTheDocument();
    expect(panel.getByText('base64')).toBeInTheDocument();
    expect(panel.queryByText('Mode')).not.toBeInTheDocument();
  });

  it('shows the TLS and IKE options a protocol declares', async () => {
    vi.spyOn(api, 'getCbomComponentDetail').mockResolvedValue(detail('PROTOCOL', 'Gateway', { protocolVersion: '1.3' }, {
      cipherSuites: [
        { name: 'TLS_AES_256_GCM_SHA384', tlsGroups: ['X25519MLKEM768', 'x25519'], tlsSignatureSchemes: ['mldsa65'] },
        { name: 'TLS_AES_128_GCM_SHA256', tlsGroups: ['x25519'] },
      ],
      ikev2TransformTypes: { ke: [{ group: 36 }, { group: 19, algorithm: 'ecdh' }], auth: [{ name: 'RSA' }], encr: [{ name: 'ENCR_AES_GCM_16', keyLength: 256 }, 'aes'] },
    }));
    renderWithProviders(<CbomComponentDetailPanel componentId="c-1" onClose={() => undefined} />);
    const panel = await overview();
    expect(await screen.findByText('X25519MLKEM768, x25519')).toBeInTheDocument();
    expect(panel.getByText('mldsa65')).toBeInTheDocument();
    expect(panel.getByText('Group 36; Group 19')).toBeInTheDocument();
    expect(panel.getByText('RSA')).toBeInTheDocument();
    expect(panel.getByText('ENCR_AES_GCM_16, 256 bits; aes')).toBeInTheDocument();
  });

  it('leaves out protocol options that were not declared', async () => {
    vi.spyOn(api, 'getCbomComponentDetail').mockResolvedValue(detail('PROTOCOL', 'Gateway', { protocolVersion: '1.3' }, {
      cipherSuites: [{ name: 'TLS_AES_256_GCM_SHA384' }], ikev2TransformTypes: { esn: true } }));
    renderWithProviders(<CbomComponentDetailPanel componentId="c-1" onClose={() => undefined} />);
    const panel = await overview();
    await screen.findByText(/TLS_AES_256_GCM_SHA384/);
    expect(panel.queryByText('TLS groups offered')).not.toBeInTheDocument();
    expect(panel.queryByText('IKE key exchange offered')).not.toBeInTheDocument();
  });
});
