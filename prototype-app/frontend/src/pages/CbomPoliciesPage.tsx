import { useSearchParams } from 'react-router-dom';
import { useActor } from '../features/auth/context';
import { hasRole } from '../features/auth/roles';
import { CbomRulesPanel } from '../features/cbom/CbomRulesPanel';
import { LibraryOverridesPanel } from '../features/cbom/LibraryOverridesPanel';
import { PolicyProfilePanel } from '../features/cbom/PolicyProfilePanel';
import { CbomSuppressionSettingsPanel } from '../features/findings/CbomSuppressionSettingsPanel';
import { PolicyHero } from '../features/policies/PolicyControls';

const TABS = [
  { key: 'rules', label: 'Rules' },
  { key: 'profile', label: 'PQC profile' },
  { key: 'libraries', label: 'Libraries' },
  { key: 'suppression', label: 'Suppression & exceptions' },
] as const;

export function CbomPoliciesPage() {
  const isTenantAdmin = hasRole(useActor(), 'TENANT_ADMIN');
  const [params, setParams] = useSearchParams();
  const tab = TABS.find((item) => item.key === params.get('tab'))?.key ?? 'rules';

  return (
    <div className="ai-security-page ui2-governance-family">
      <PolicyHero>
        Every rule is on by default. Turn one off to stop checking it in this workspace and defer its findings.
      </PolicyHero>
      <div className="section-tab-row policy-page-tabs" role="tablist" aria-label="CBOM and PQC policy sections">
        {TABS.map((item) => (
          <button key={item.key} type="button" role="tab" id={`cbom-policy-tab-${item.key}`} aria-selected={tab === item.key} aria-controls="cbom-policy-tabpanel"
            className={tab === item.key ? 'section-tab-btn active' : 'section-tab-btn'}
            onClick={() => setParams(item.key === 'rules' ? {} : { tab: item.key }, { replace: true })}>
            {item.label}
          </button>
        ))}
      </div>
      <div id="cbom-policy-tabpanel" className="policy-page-tabpanel" role="tabpanel" aria-labelledby={`cbom-policy-tab-${tab}`}>
        {tab === 'rules' && <CbomRulesPanel />}
        {tab === 'profile' && <PolicyProfilePanel />}
        {tab === 'libraries' && <LibraryOverridesPanel />}
        {tab === 'suppression' && (isTenantAdmin ? <CbomSuppressionSettingsPanel />
          : <section className="panel"><p className="panel-caption">Only a tenant administrator can view and change suppression limits.</p></section>)}
      </div>
    </div>
  );
}
