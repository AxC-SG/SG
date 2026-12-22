import React from 'react';
import { SegmentedControl } from '../components/SegmentedControl';
import { CbomRulesPanel } from '../features/cbom/CbomRulesPanel';
import { LibraryOverridesPanel } from '../features/cbom/LibraryOverridesPanel';
import { PolicyProfilePanel } from '../features/cbom/PolicyProfilePanel';
import { CbomSuppressionSettingsPanel } from '../features/findings/CbomSuppressionSettingsPanel';

type PolicySection = 'rules' | 'profile' | 'suppression';

export function CbomPoliciesPage() {
  const [section, setSection] = React.useState<PolicySection>('rules');

  return (
    <div className="bom-inventory-page ui2-inventory-family">
      <SegmentedControl<PolicySection>
        ariaLabel="CBOM and PQC policy section"
        value={section}
        onChange={setSection}
        options={[
          { value: 'rules', label: 'Rules & PQC profile' },
          { value: 'profile', label: 'Libraries' },
          { value: 'suppression', label: 'Suppression & exceptions' },
        ]}
      />
      {section === 'rules' && (
        <>
          <CbomRulesPanel />
          <PolicyProfilePanel />
        </>
      )}
      {section === 'profile' && <LibraryOverridesPanel />}
      {section === 'suppression' && <CbomSuppressionSettingsPanel />}
    </div>
  );
}
