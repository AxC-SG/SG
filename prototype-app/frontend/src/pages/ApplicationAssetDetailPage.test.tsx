import { fireEvent, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { Routes, Route } from 'react-router-dom';
import { api, type ApplicationRiskSummary } from '../api/client';
import { renderWithProviders } from '../test/test-utils';
import { ApplicationAssetDetailPage } from './ApplicationAssetDetailPage';

vi.mock('../features/inventory/ApplicationDetailPanel',() => ({ApplicationDetailPanel:({app,onBack}:{app:ApplicationRiskSummary;onBack:()=>void}) => <div>Application: {app.assetName}<button onClick={onBack}>Back to finding</button></div>}));
afterEach(() => vi.restoreAllMocks());
function renderPage() {
  return renderWithProviders(<Routes><Route path="/inventory/applications/:assetId" element={<ApplicationAssetDetailPage/>}/><Route path="/findings/F-1" element={<div>Finding F-1</div>}/></Routes>,{route:'/inventory/applications/kanra?returnTo=%2Ffindings%2FF-1'});
}
it('loads the requested application through the application API and returns to the finding',async () => {
  vi.spyOn(api,'getApplicationRisk').mockResolvedValue([{assetId:'other',assetName:'Other'},{assetId:'kanra',assetName:'Kanra'}] as ApplicationRiskSummary[]);
  const host=vi.spyOn(api,'getHostAssetDetail');
  renderPage();
  expect(await screen.findByText('Application: Kanra')).toBeInTheDocument();
  expect(screen.queryByText('Application: Other')).not.toBeInTheDocument();
  expect(host).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button',{name:'Back to finding'}));
  expect(await screen.findByText('Finding F-1')).toBeInTheDocument();
});
it('shows a useful missing-application message without attempting a host lookup',async () => {
  vi.spyOn(api,'getApplicationRisk').mockResolvedValue([]);
  renderPage();expect(await screen.findByText('Application not found.')).toBeInTheDocument();
});
it('allows retrying a failed application lookup',async () => {
  vi.spyOn(api,'getApplicationRisk').mockRejectedValueOnce(new Error('Unavailable')).mockResolvedValue([{assetId:'kanra',assetName:'Kanra'}] as ApplicationRiskSummary[]);
  renderPage();expect(await screen.findByRole('alert')).toHaveTextContent('Application details could not be loaded.');
  fireEvent.click(screen.getByRole('button',{name:'Retry application details'}));
  expect(await screen.findByText('Application: Kanra')).toBeInTheDocument();
});
