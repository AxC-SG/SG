import { screen, within, waitFor } from '@testing-library/react';
import { afterEach, it, expect, vi } from 'vitest';
import { api, type BomComponentDetail } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { packageIntelligence, type PackageEvidence } from '../package-intelligence/api';
import { fixIntelligenceApi } from '../fix-intelligence/api';
import { FindingComponentRemediation } from './FindingComponentRemediation';
import type { Finding } from './types';

afterEach(() => vi.restoreAllMocks());
it('shares component recommendations for exact finding versions and combines fixes from every covered CVE', async () => {
  const finding={ exposures: [
    { componentId:'one', externalId:'CVE-1', state:'AFFECTED' },
    { componentId:'two', externalId:'CVE-2', state:'AFFECTED' },
    { componentId:'cleared', externalId:'CVE-3', state:'CLEARED' },
  ] } as Finding;
  const details=vi.spyOn(api,'getBomComponentDetail').mockImplementation(async id => ({componentId:id, assetId:'app', version:id, isEol:id==='one', cves:[{ externalId:id==='one'?'CVE-1':'CVE-2', applicabilityState:'APPLICABLE' }, {externalId:'UNRELATED',applicabilityState:'APPLICABLE'}]} as BomComponentDetail));
  const evidence=vi.spyOn(packageIntelligence,'read').mockImplementation(async (_kind,id) => [{componentId:id,purl:`pkg:npm/glob@${id}`,reason:'',checkedAt:null,snapshotId:'snapshot',state:'PUBLISHED',evidence:{version:{isDeprecated:id==='one',deprecatedReason:'Use a maintained release.',attestations:[]},project:{scorecard:{checks:[{name:"Code-Review",score:0}]}},upgradeCandidates:[{versionKey:{system:'NPM',name:'glob',version:'14.0.6'}}]}} as PackageEvidence]);
  const fixes=vi.spyOn(fixIntelligenceApi,'context').mockImplementation(async ({cveId}) => ({cveId:cveId??null,assetId:'app',fixes:[{fixId:'shared',displayId:'FIX-1',title:'Upgrade glob',fixType:'PATCH',status:'ACTIVE',severity:'MEDIUM',cveIds:['CVE-1','CVE-2'],assetStatus:null,assetProvider:null,scheduledAt:null,deadlineAt:null,installedAt:null,coveragePercent:null}]}));
  renderWithProviders(<ActorContextState.Provider value={{tenantId:'tenant'} as ActorContext}><FindingComponentRemediation finding={finding} assetId="app" /></ActorContextState.Provider>);
  const recommendations=await screen.findByRole('region',{name:'Remediation options'});
  expect(await within(recommendations).findByRole('link',{name:'Investigate glob@14.0.6'})).toBeInTheDocument();
  expect(screen.getAllByRole('region',{name:'Remediation options'})).toHaveLength(1);
  expect(screen.queryByText('Remediation recommendation',{exact:true})).not.toBeInTheDocument();
  expect(within(recommendations).queryByText('Review upstream repository practices')).not.toBeInTheDocument();
  expect(within(recommendations).queryByText('Verify replacement provenance')).not.toBeInTheDocument();
  expect(within(recommendations).getByText('Move EOL versions to supported releases')).toBeInTheDocument();
  expect(within(recommendations).getByText('Choose a maintained replacement')).toBeInTheDocument();
  expect(within(recommendations).queryByRole('button',{name:'Address applicable vulnerabilities'})).not.toBeInTheDocument();
  expect(screen.queryByRole('region',{name:'Needs Attention'})).not.toBeInTheDocument();
  expect(await screen.findAllByRole('link',{name:'Upgrade glob'})).toHaveLength(1);
  await waitFor(() => expect(fixes).toHaveBeenCalledWith({cveId:'CVE-2',assetId:'app'}));
  expect(fixes).toHaveBeenCalledWith({cveId:'CVE-1',assetId:'app'});
  expect(fixes).not.toHaveBeenCalledWith(expect.objectContaining({cveId:'CVE-3'}));
  expect(details).toHaveBeenCalledTimes(2);expect(evidence).not.toHaveBeenCalledWith('components','cleared');
});
