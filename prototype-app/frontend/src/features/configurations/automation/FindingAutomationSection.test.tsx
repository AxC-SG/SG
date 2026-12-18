import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../../api/client';
import { ActorContextState } from '../../auth/context';
import type { ActorContext } from '../../auth/types';
import { renderWithProviders } from '../../../test/test-utils';
import { FindingAutomationSection } from './FindingAutomationSection';
import type { AutomationPolicyRecord } from './types';

const actor = { tenantId: 'tenant-one', roles: ['ROLE_TENANT_ADMIN'] } as ActorContext;
const policy: AutomationPolicyRecord = { id: 'policy-one', name: 'Critical policy', enabled: true, revision: 2, next_run_at: null, config: { name: 'Critical policy', enabled: true, mode: 'CREATE_FINDINGS', applicationIds: [], packageNames: [], severities: ['CRITICAL'], minimumConfidence: .9, triggers: ['MANUAL','SBOM_EVALUATED'], scheduleHours: null } };
function ui(canEdit = true, tenant = actor) { return <ActorContextState.Provider value={tenant}><FindingAutomationSection canEdit={canEdit} /></ActorContextState.Provider>; }
describe('Tenant finding automation', () => {
 beforeEach(() => {
  vi.spyOn(api, 'listFindingAutomationPolicies').mockResolvedValue([policy]);
  vi.spyOn(api, 'listFindingAutomationRuns').mockResolvedValue([]);
  vi.spyOn(api, 'getFindingAutomationScopeOptions').mockResolvedValue({assets:[{id:'host-one',name:'Host one',type:'HOST'}],applications:[{id:'app-one',name:'Application one'}],software:[{id:'software-one',name:'Library one',vendor:null}],bomSources:[{id:'source-one',asset_id:'app-one',asset_name:'Application one',source_reference:'CI SBOM',supplier:null}]});
  vi.spyOn(api, 'saveFindingAutomationPolicy').mockResolvedValue({id:'policy-two'});
  vi.spyOn(api, 'executeFindingAutomation').mockResolvedValue({id:'run-one'});
  vi.spyOn(api, 'previewFindingAutomation').mockResolvedValue([]);
  vi.spyOn(api, 'getTicketingProviderStatus').mockResolvedValue({activeProvider:null,activeProviderName:null,configuredProviders:[],overridden:[]});
 });
 afterEach(() => vi.restoreAllMocks());
 it('loads policies from the server and queues execution without a browser investigation', async () => {
  const storage=vi.spyOn(Storage.prototype,'setItem');
  renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'Execute Now'}));
  await waitFor(()=>expect(api.executeFindingAutomation).toHaveBeenCalledWith('policy-one',expect.any(String)));
  expect(await screen.findByText(/Run queued/)).toBeInTheDocument();expect(storage).not.toHaveBeenCalled();
 });
 it('saves a server policy with explicit investigation mode and scheduled trigger', async () => {
  renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'+ New Auto Investigation Rule'}));
  fireEvent.change(screen.getByLabelText('Rule name'),{target:{value:'New policy'}});
  fireEvent.click(screen.getByLabelText('Scheduled reconciliation'));
  fireEvent.click(screen.getByRole('button',{name:'Create Rule'}));
  await waitFor(()=>expect(api.saveFindingAutomationPolicy).toHaveBeenCalledWith(null,expect.objectContaining({name:'New policy',mode:'INVESTIGATE_THEN_CREATE',scheduleHours:24,triggers:expect.arrayContaining(['SCHEDULE'])})));
 });
 it('offers no write controls to a reader',async()=>{renderWithProviders(ui(false));await screen.findByText('Critical policy');expect(screen.queryByRole('button',{name:'Execute Now'})).not.toBeInTheDocument();expect(screen.queryByRole('button',{name:'+ New Auto Investigation Rule'})).not.toBeInTheDocument();});
 it('clears the form and selections when the tenant changes',async()=>{
  const view=renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'+ New Auto Investigation Rule'}));fireEvent.change(screen.getByLabelText('Rule name'),{target:{value:'Tenant one draft'}});
  vi.mocked(api.listFindingAutomationPolicies).mockResolvedValue([]);view.rerender(ui(true,{...actor,tenantId:'tenant-two'}));
  expect(await screen.findByText('No finding automation policies configured.')).toBeInTheDocument();expect(screen.queryByDisplayValue('Tenant one draft')).not.toBeInTheDocument();
 });
 it('shows API failures instead of substituting browser defaults',async()=>{vi.mocked(api.listFindingAutomationPolicies).mockRejectedValue(new Error('Unavailable'));renderWithProviders(ui());expect(await screen.findByText('Automation policies could not be loaded.')).toBeInTheDocument();expect(screen.queryByText('Critical policy')).not.toBeInTheDocument();});
 it('restores independent investigation and all inventory scopes with typed CVE conditions',async()=>{
  renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'+ New Auto Investigation Rule'}));
  fireEvent.change(screen.getByLabelText('Rule name'),{target:{value:'Broad investigation'}});
  fireEvent.click(screen.getByLabelText('Create findings'));
  fireEvent.click(screen.getByRole('button',{name:'+ Add Condition'}));fireEvent.click(screen.getByRole('menuitem',{name:'CVSS Score'}));
  fireEvent.change(screen.getByLabelText('Condition 1 value'),{target:{value:'9.5'}});
  fireEvent.change(screen.getByLabelText('Asset scope'),{target:{value:'SELECTED'}});
  expect(screen.getByRole('button',{name:'Create Rule'})).toBeDisabled();
  fireEvent.click(screen.getByLabelText('Host one · HOST'));
  fireEvent.change(screen.getByLabelText('Application scope'),{target:{value:'SELECTED'}});fireEvent.click(screen.getByLabelText('Application one'));
  fireEvent.change(screen.getByLabelText('SBOM scope'),{target:{value:'SELECTED'}});fireEvent.click(screen.getByLabelText('Application one · CI SBOM'));
  fireEvent.change(screen.getByLabelText('Software scope'),{target:{value:'SELECTED'}});fireEvent.click(screen.getByLabelText('Library one'));
  fireEvent.click(screen.getByRole('button',{name:'Create Rule'}));
  await waitFor(()=>expect(api.saveFindingAutomationPolicy).toHaveBeenCalledWith(null,expect.objectContaining({mode:'INVESTIGATE_ONLY',scopes:['SOFTWARE_ASSETS','SBOM_APPLICATIONS'],assetIds:['host-one'],applicationIds:['app-one'],softwareIdentityIds:['software-one'],bomSourceIds:['source-one'],conditions:[{field:'CVSS',operator:'GTE',value:'9.5'}]})));
 });
 it('removes excluded scope selections rather than sending hidden filters',async()=>{
  renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'+ New Auto Investigation Rule'}));fireEvent.change(screen.getByLabelText('Rule name'),{target:{value:'Software only'}});
  fireEvent.click(screen.getByLabelText('SBOM applications'));expect(screen.queryByLabelText('Application scope')).not.toBeInTheDocument();expect(screen.queryByLabelText('SBOM scope')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button',{name:'Create Rule'}));
  await waitFor(()=>expect(api.saveFindingAutomationPolicy).toHaveBeenCalledWith(null,expect.objectContaining({scopes:['SOFTWARE_ASSETS'],applicationIds:[],bomSourceIds:[],triggers:expect.not.arrayContaining(['SBOM_EVALUATED'])})));
 });

 it('offers all requested criteria and saves typed availability and attack conditions',async()=>{
  renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'+ New Auto Investigation Rule'}));fireEvent.change(screen.getByLabelText('Rule name'),{target:{value:'Evidence criteria'}});
  fireEvent.click(screen.getByRole('button',{name:'+ Add Condition'}));
  for(const name of ['Description','Severity','CVSS Score','EPSS Score','Exploit Available','In CISA KEV','Patch Available','Attack Vector','Attack Complexity'])expect(screen.getByRole('menuitem',{name})).toBeInTheDocument();
  fireEvent.click(screen.getByRole('menuitem',{name:'Description'}));fireEvent.change(screen.getByLabelText('Condition 1 value'),{target:{value:'remote execution'}});
  for(const name of ['Exploit Available','Patch Available','Attack Vector','Attack Complexity']){fireEvent.click(screen.getByRole('button',{name:'+ Add Condition'}));fireEvent.click(screen.getByRole('menuitem',{name}));}
  fireEvent.click(screen.getByRole('button',{name:'Create Rule'}));
  await waitFor(()=>expect(api.saveFindingAutomationPolicy).toHaveBeenCalledWith(null,expect.objectContaining({conditions:[{field:'DESCRIPTION',operator:'CONTAINS',value:'remote execution'},{field:'EXPLOIT_AVAILABLE',operator:'EQ',value:'true'},{field:'PATCH_AVAILABLE',operator:'EQ',value:'true'},{field:'ATTACK_VECTOR',operator:'EQ',value:'NETWORK'},{field:'ATTACK_COMPLEXITY',operator:'EQ',value:'LOW'}]})));
 });

 it('offers only configured ticket systems and saves the chosen one',async()=>{
  vi.mocked(api.getTicketingProviderStatus).mockResolvedValue({activeProvider:'jira',activeProviderName:'Jira',configuredProviders:['jira','servicenow'],overridden:['servicenow']});
  renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'+ New Auto Investigation Rule'}));
  fireEvent.change(screen.getByLabelText('Rule name'),{target:{value:'Ticket rule'}});
  const target=screen.getByLabelText('Ticket system');await waitFor(()=>expect(target).not.toBeDisabled());
  expect(Array.from((target as HTMLSelectElement).options).map(o=>o.textContent)).toEqual(['No tickets','Jira','ServiceNow']);
  fireEvent.change(target,{target:{value:'JIRA'}});
  fireEvent.click(screen.getByRole('button',{name:'Create Rule'}));
  await waitFor(()=>expect(api.saveFindingAutomationPolicy).toHaveBeenCalledWith(null,expect.objectContaining({ticketTarget:'JIRA'})));
 });
 it('shows a blank, disabled ticket choice when no ticketing integration is configured',async()=>{
  renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'+ New Auto Investigation Rule'}));
  const target=screen.getByLabelText('Ticket system') as HTMLSelectElement;
  expect(await screen.findByText(/No ticketing integration is configured/)).toBeInTheDocument();
  expect(target).toBeDisabled();expect(Array.from(target.options).map(o=>o.textContent)).toEqual(['']);
 });
 it('does not offer tickets without finding creation',async()=>{
  vi.mocked(api.getTicketingProviderStatus).mockResolvedValue({activeProvider:'servicenow',activeProviderName:'ServiceNow',configuredProviders:['servicenow'],overridden:[]});
  renderWithProviders(ui());fireEvent.click(await screen.findByRole('button',{name:'+ New Auto Investigation Rule'}));
  const target=screen.getByLabelText('Ticket system') as HTMLSelectElement;await waitFor(()=>expect(target).not.toBeDisabled());
  fireEvent.change(target,{target:{value:'SERVICENOW'}});fireEvent.click(screen.getByLabelText('Create findings'));
  expect(target).toBeDisabled();expect(target.value).toBe('');
 });

});
