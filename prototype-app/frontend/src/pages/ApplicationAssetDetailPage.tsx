import { useQuery } from '@tanstack/react-query';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import { AsyncSection } from '../components/AsyncSection';
import { ApplicationDetailPanel } from '../features/inventory/ApplicationDetailPanel';
import { useActor } from '../features/auth/context';

/** Application assets use BOM/application details rather than the host-only inventory API. */
export function ApplicationAssetDetailPage() {
  const { assetId } = useParams<{ assetId: string }>();
  const [search] = useSearchParams();
  const navigate = useNavigate();
  const actor = useActor();
  const applications = useQuery({
    queryKey: ['application-risk', actor?.tenantId],
    queryFn: () => api.getApplicationRisk(),
  });
  const app = applications.data?.find(item => item.assetId === assetId);
  const requestedReturn = search.get('returnTo');
  const returnTo = requestedReturn?.startsWith('/') && !requestedReturn.startsWith('//') ? requestedReturn : '/inventory/bom-components';
  if (app) return <ApplicationDetailPanel app={app} onBack={() => navigate(returnTo)} />;
  return <div className="page-grid ui2-inventory-family">
    <button type="button" className="btn btn-secondary" onClick={() => navigate(returnTo)}>← Back</button>
    <AsyncSection state={applications.isPending ? 'pending' : applications.isError ? 'error' : 'empty'}
      loadingLabel="Loading application details…" errorMessage="Application details could not be loaded."
      emptyMessage="Application not found." onRetry={() => void applications.refetch()} retryLabel="Retry application details" />
  </div>;
}
