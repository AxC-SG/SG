import { policyFrameworks, type PolicyFramework } from './frameworkMappings';

function FrameworkLogo({ framework }: { framework: PolicyFramework }) {
  const label = framework.controls.length > 0 ? `${framework.name}: ${framework.controls.join(', ')}` : framework.name;
  const isOwasp = framework.key.startsWith('OWASP_');
  if (!isOwasp) return <span title={label}>{framework.name}</span>;
  // Both frameworks are from OWASP, so a short tag tells them apart without hovering.
  const tag = framework.key.includes('AGENTIC') ? 'Agentic' : 'LLM';
  return (
    <span className="ai-policy-framework-logo" role="img" aria-label={label} title={label}>
      <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
        <circle cx="12" cy="12" r="10.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <ellipse cx="12" cy="14" rx="2.6" ry="4.6" fill="currentColor" />
        <circle cx="12" cy="7.6" r="1.8" fill="currentColor" />
        <path d="M10 12 5.5 9 M14 12l4.5-3 M9.6 14.5H5 M14.4 14.5H19 M10.2 17l-3 2.3 M13.8 17l3 2.3" stroke="currentColor" strokeWidth="1.2" fill="none" />
      </svg>
      <span aria-hidden="true">{tag}</span>
    </span>
  );
}

export function FrameworkLogos({ mappingsJson }: { mappingsJson?: string }) {
  const frameworks = policyFrameworks(mappingsJson);
  if (frameworks.length === 0) return <small>—</small>;
  return <div className="ai-policy-framework-logos">{frameworks.map((framework) => <FrameworkLogo key={framework.name} framework={framework} />)}</div>;
}
