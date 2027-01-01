import type { CbomRuleImpactPreview } from '../../api/client';

/** What a rule or threshold change would do, as the server calculated it. */
export function RuleImpact({ impact }: { impact: CbomRuleImpactPreview }) {
  const changed = Object.entries(impact.changedParameters);
  return (
    <div className="notice" role="status">
      <div>
        Impact over {impact.activeComponents} active components: weak-key findings {impact.currentWeakKeyFindings}
        {' → '}{impact.projectedWeakKeyFindings}; expiring-certificate findings {impact.currentExpiringCertificateFindings}
        {' → '}{impact.projectedExpiringCertificateFindings}.
      </div>
      {changed.length > 0 && (
        <div>Thresholds: {changed.map(([name, [before, after]]) => `${name} ${before ?? '—'} → ${after}`).join('; ')}.</div>
      )}
      {impact.rulesTurnedOff.length > 0 && (
        <div>
          <strong>Switches off {impact.rulesTurnedOff.join(', ')}.</strong> {impact.findingsToDefer} open
          {' '}{impact.findingsToDefer === 1 ? 'finding is' : 'findings are'} deferred, not marked as fixed. Builds that these
          findings would block can now pass.
        </div>
      )}
      {impact.rulesTurnedOn.length > 0 && (
        <div>Switches on {impact.rulesTurnedOn.join(', ')}. Active CBOMs are checked again and findings that still apply reopen.</div>
      )}
      {impact.safetyBounds.length > 0 && <div className="panel-caption">Bounds: {impact.safetyBounds.join(', ')}.</div>}
    </div>
  );
}
