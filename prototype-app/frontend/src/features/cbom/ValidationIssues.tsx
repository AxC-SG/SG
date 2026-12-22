import type { ValidationIssue } from './validationIssueParsing';

/** Lists schema validation issues by field path, under the form's error message. */
export function ValidationIssues({ issues }: { issues: ValidationIssue[] }) {
  if (issues.length === 0) return null;
  return (
    <div className="form-error" role="group" aria-label="Validation issues">
      <p style={{ margin: 0 }}>{issues.length === 1 ? '1 field failed validation:' : `${issues.length} fields failed validation:`}</p>
      <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
        {issues.map((issue, index) => (
          <li key={`${issue.path}-${index}`}><code>{issue.path || '/'}</code> {issue.message}</li>
        ))}
      </ul>
    </div>
  );
}
