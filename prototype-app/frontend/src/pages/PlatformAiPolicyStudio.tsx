import { useSearchParams } from 'react-router-dom';
import { PlatformAiPolicyCatalog } from '../features/ai-security/PlatformAiPolicyCatalog';
import { PlatformCbomRulesPanel } from '../features/cbom/PlatformCbomRulesPanel';

const TABS = [{ key: 'ai', label: 'AI Policy Catalog' }, { key: 'crypto', label: 'Crypto Rules' }] as const;

export function PlatformAiPolicyStudio() {
  const [params, setParams] = useSearchParams();
  const tab = params.get('tab') === 'crypto' ? 'crypto' : 'ai';

  return (
    <section className="platform-ai-policy-studio">
      <header className="ai-security-hero policies policy-studio-hero">
        <div>
          <span className="ai-security-kicker">Tenant Management / Policies</span>
          <h2>Policy distribution</h2>
          <p>Policies and rules ship with each release. A live one is on for every tenant; a tenant admin can turn it off for their own workspace, and pausing it here stops it for everyone.</p>
        </div>
      </header>
      <div className="section-tab-row" role="tablist" aria-label="Policy distribution sections">
        {TABS.map((item) => (
          // The two lists filter by different things, so a tab opens without the other's filters.
          <button key={item.key} type="button" role="tab" id={`policy-tab-${item.key}`} aria-selected={tab === item.key} aria-controls="policy-tabpanel"
            className={tab === item.key ? 'section-tab-btn active' : 'section-tab-btn'}
            onClick={() => { if (tab !== item.key) setParams(item.key === 'crypto' ? { tab: 'crypto' } : {}, { replace: true }); }}>
            {item.label}
          </button>
        ))}
      </div>
      <div id="policy-tabpanel" role="tabpanel" aria-labelledby={`policy-tab-${tab}`}>
        {tab === 'crypto' ? <PlatformCbomRulesPanel /> : <PlatformAiPolicyCatalog />}
      </div>
    </section>
  );
}
