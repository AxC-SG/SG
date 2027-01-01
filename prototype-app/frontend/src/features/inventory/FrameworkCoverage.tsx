import type { FrameworkAlignment } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { BreakdownBars } from './BreakdownBars';
import { FRAMEWORK_ALIGNMENTS, frameworkFilterKey, useFrameworkCoverage } from './frameworkAlignment';

/** NIST and NSA side by side. It loads on its own, so a failure here leaves the other reports in place. */
export function FrameworkCoverageCard({ onOpen }: { onOpen: (key: string) => void }) {
  const query = useFrameworkCoverage();
  const title = query.data ? `${query.data.frameworks.map(framework => framework.name).join(' and ')} coverage` : 'NIST and NSA coverage';
  return <section className="panel framework-coverage" aria-label={title}>
    <div className="panel-header"><div>
      <h5>{title}</h5>
      <span className="panel-caption">
        Applications whose listed algorithms line up with each framework. This is alignment from CBOM evidence, not proof of compliance.
      </span>
    </div></div>
    {query.isPending && <p role="status" className="panel-caption">Loading framework coverage…</p>}
    {query.isError && !query.data && <AsyncSection state="error" errorMessage="Framework coverage could not be loaded." onRetry={() => void query.refetch()}
      retryLabel="Retry framework coverage" retrying={query.isFetching} />}
    {query.data && <div className="framework-coverage-grid">
      {query.data.frameworks.map(framework => {
        const decided = framework.aligned + framework.notAligned;
        return <div key={framework.id} role="group" aria-label={`${framework.name} alignment`}>
          <h6>{framework.name} <span className="panel-caption">
            {framework.citationUrl ? <a href={framework.citationUrl} target="_blank" rel="noreferrer">{framework.title}</a> : framework.title}
          </span></h6>
          <dl>
            <div><dt>Aligned</dt><dd>{framework.alignedPercent == null ? '—' : `${framework.alignedPercent}%`}</dd>
              <dd className="panel-caption">{framework.aligned} of {decided} with enough evidence</dd></div>
            <div><dt>Evidence coverage</dt><dd>{framework.evidencePercent}%</dd>
              <dd className="panel-caption">{decided} of {framework.total} applications</dd></div>
          </dl>
          <BreakdownBars total={framework.total} unit="application" labelPrefix={`${framework.name}, `}
            rows={(Object.keys(FRAMEWORK_ALIGNMENTS) as FrameworkAlignment[]).map(key => ({ key, ...FRAMEWORK_ALIGNMENTS[key],
              count: key === 'ALIGNED' ? framework.aligned : key === 'NOT_ALIGNED' ? framework.notAligned : framework.unknown }))}
            onSelect={key => onOpen(frameworkFilterKey(framework.id, key as FrameworkAlignment))} />
        </div>;
      })}
    </div>}
  </section>;
}
