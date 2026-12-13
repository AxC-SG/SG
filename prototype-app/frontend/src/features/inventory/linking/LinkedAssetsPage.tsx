import React from 'react';
import { useSearchParams } from 'react-router-dom';
import { SegmentedControl } from '../../../components/SegmentedControl';
import { useActor } from '../../auth/context';
import { canManageInventorySources } from '../../auth/roles';
import { CanonicalAssetList } from './CanonicalAssetList';
import { CoverageGapsPanel } from './CoverageGapsPanel';
import { LinkingSettingsPanel } from './LinkingSettingsPanel';
import { ReviewQueuePanel } from './ReviewQueuePanel';

type Tab = 'assets' | 'review' | 'coverage' | 'settings';
type TypeFilter = 'HOST' | 'CONTAINER_IMAGE' | 'APPLICATION';

const TYPE_OPTIONS: Array<{ value: TypeFilter; label: string }> = [
  { value: 'HOST', label: 'Hosts' },
  { value: 'CONTAINER_IMAGE', label: 'Images' },
  { value: 'APPLICATION', label: 'Repositories' }
];

/**
 * Inventory → Linked assets: records from several tools that describe the same host, image or repository, grouped into
 * one asset. Reviewing and settings are for TENANT_ADMIN and INVENTORY_ADMIN; the server enforces the same rule.
 */
export function LinkedAssetsPage(): React.ReactElement {
  const actor = useActor();
  const isAdmin = canManageInventorySources(actor);
  const [params, setParams] = useSearchParams();
  const requested = (params.get('tab') ?? 'assets') as Tab;
  const tab: Tab = !isAdmin && (requested === 'review' || requested === 'settings') ? 'assets'
    : ['assets', 'review', 'coverage', 'settings'].includes(requested) ? requested : 'assets';
  const type = (params.get('type') ?? 'HOST') as TypeFilter;
  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    next.set(key, value);
    setParams(next, { replace: true });
  };
  const tabs: Array<{ value: Tab; label: string }> = [
    { value: 'assets', label: 'Linked assets' },
    ...(isAdmin ? [{ value: 'review' as Tab, label: 'Review queue' }] : []),
    { value: 'coverage', label: 'Coverage gaps' },
    ...(isAdmin ? [{ value: 'settings' as Tab, label: 'Settings' }] : [])
  ];

  return (
    <section className="panel ui2-inventory-family inv-linked-assets">
      <div className="panel-header">
        <div>
          <h2>Linked assets</h2>
          <span className="panel-caption">
            The same machine, image or repository reported by several tools, grouped on strong identifiers. Source records
            stay as they are.
          </span>
        </div>
      </div>
      <SegmentedControl options={tabs} value={tab} onChange={(value) => update('tab', value)} ariaLabel="Linked assets views" />
      {tab === 'assets' && (
        <>
          <SegmentedControl options={TYPE_OPTIONS} value={type} onChange={(value) => update('type', value)} ariaLabel="Asset type" />
          <CanonicalAssetList
            key={type}
            filters={{ type, minMembers: 2 }}
            caption="Assets reported by more than one source."
            emptyMessage="No assets are reported by more than one source yet."
          />
        </>
      )}
      {tab === 'review' && <ReviewQueuePanel />}
      {tab === 'coverage' && <CoverageGapsPanel />}
      {tab === 'settings' && <LinkingSettingsPanel />}
    </section>
  );
}
